package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/auth"
	"github.com/bjerre-io/mail-mcp/internal/ingest"
	"github.com/bjerre-io/mail-mcp/internal/origin"
	"github.com/bjerre-io/mail-mcp/internal/pgtest"
	"github.com/bjerre-io/mail-mcp/internal/store"
	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = "api.example.com" // as through the tunnel
	if b != "" {
		r.Header.Set("Authorization", "Bearer "+string(b))
	}
	return http.DefaultTransport.RoundTrip(r)
}

// A mail goes in the way the Worker brings it and comes out the way the agent asks for it.
func TestInAndOut(t *testing.T) {
	const box, public = "agent@mail.example.com", "https://api.example.com/mcp/mail"
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var logged syncBuffer
	log := slog.New(slog.NewTextHandler(&logged, nil))
	db, err := store.Open(ctx, pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mailKey := []byte("0123456789abcdef0123456789abcdef")
	in, err := ingest.New(mailKey, origin.Rules{Mailbox: box, Domains: []string{"simplelogin.co"}}, db, log)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /mail-in", in)
	cfg := auth.Config{Issuer: "https://auth.example.com/", Audience: public, Groups: []string{"mail"}, Subjects: []string{"owner"}}
	if err := addMCP(ctx, mux, db, nil, nil, log, cfg, func(*jwt.Token) (any, error) { return &key.PublicKey, nil }); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	url := "http://" + ln.Addr().String()
	served := make(chan error, 1)
	go func() { served <- serve(ctx, &http.Server{Handler: mux}, ln, 10*time.Second) }()

	deliver := func(subject, kind string) {
		t.Helper()
		raw := "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=simplelogin.co\r\n" +
			"From: \"Ann - ann at example.org\" <ann_xyz@simplelogin.co>\r\nTo: shop@example.net\r\nSubject: " + subject + "\r\n" +
			"X-SimpleLogin-Type: " + kind + "\r\nX-SimpleLogin-EmailLog-ID: 1\r\nX-SimpleLogin-Envelope-To: shop@example.net\r\n\r\nThe parcel\r\n"
		sum := sha256.Sum256([]byte(raw))
		env, _ := json.Marshal(map[string]string{"from": "a@example.org", "to": box})
		ts, e, d := strconv.FormatInt(time.Now().Unix(), 10), base64.RawURLEncoding.EncodeToString(env), hex.EncodeToString(sum[:])
		r, _ := http.NewRequest("POST", url+"/mail-in", strings.NewReader(raw))
		for k, v := range map[string]string{"Timestamp": ts, "Envelope": e, "Digest": d, "Signature": ingest.Sign(mailKey, ts, e, d)} {
			r.Header.Set("X-Mail-"+k, v)
		}
		if code, _, body := send(t, http.DefaultClient, r); code != 200 {
			t.Fatalf("%s: %d %s", subject, code, body)
		}
	}
	deliver("Forwarded", "Forward")
	deliver("Not forwarded", "Reply")

	token := func(sub string, groups ...string) bearer {
		s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": cfg.Issuer, "aud": public, "sub": sub, "typ": "Bearer",
			"groups": groups, "exp": time.Now().Add(time.Minute).Unix()}).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return bearer(s)
	}

	const metadata = "/.well-known/oauth-protected-resource/mcp/mail"
	for _, c := range []struct {
		name string
		who  bearer
		want int
	}{{"nobody", "", 401}, {"rubbish", "x", 401}, {"another group", token("owner", "sxsw"), 403}, {"another person", token("other", "mail"), 403}} {
		r, _ := http.NewRequest("POST", url+"/mcp/mail", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		code, h, body := send(t, &http.Client{Transport: c.who}, r)
		if code != c.want || !strings.Contains(h.Get("WWW-Authenticate"), `resource_metadata="https://api.example.com`+metadata+`"`) ||
			strings.Contains(body, "mail_") {
			t.Errorf("%s: %d %v %s", c.name, code, h, body)
		}
	}
	r, _ := http.NewRequest("GET", url+metadata, nil)
	code, _, body := send(t, http.DefaultClient, r)
	var m struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil || code != 200 || m.Resource != public || len(m.Servers) != 1 || m.Servers[0] != cfg.Issuer {
		t.Errorf("metadata: %d %s", code, body)
	}

	client, err := mcp.NewClient(&mcp.Implementation{Name: "test"}, nil).Connect(ctx,
		&mcp.StreamableClientTransport{Endpoint: url + "/mcp/mail", HTTPClient: &http.Client{Transport: token("owner", "mail")}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for tool, args := range map[string]map[string]any{"mail_list": {}, "mail_search": {"query": "PARCEL"}, "mail_read": {"id": 1}} {
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		if a := res.Content[0].(*mcp.TextContent).Text; res.IsError || !strings.Contains(a, "Forwarded") || strings.Contains(a, "Not forwarded") {
			t.Errorf("%s: %s", tool, a)
		}
	}
	res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "mail_read", Arguments: map[string]any{"id": 2}})
	if err != nil || !res.IsError {
		t.Errorf("a quarantined mail was shown: %v %v", res, err)
	}
	// Arguments that don't fit the schema: the SDK's complaint isn't logged either.
	client.CallTool(ctx, &mcp.CallToolParams{Name: "mail_search", Arguments: map[string]any{"query": 5, "Zebra": "zebra"}})

	// The agent fetches a waiting key, and its hook hears of the next mail as it arrives.
	res, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "mail_wait_key"})
	if err != nil || res.IsError {
		t.Fatalf("mail_wait_key: %v %v", res, err)
	}
	setup := res.Content[0].(*mcp.TextContent).Text
	waitKey := regexp.MustCompile(`mw_[A-Za-z0-9_-]{43}`).FindString(setup)
	if waitKey == "" || !strings.Contains(setup, "url='https://api.example.com/mail-wait'") {
		t.Fatalf("setup: %s", setup)
	}
	ask := func(key, wait string) (int, string) {
		r, _ := http.NewRequest("GET", url+"/mail-wait?wait="+wait, nil)
		r.Header.Set("X-Mail-Wait-Key", key)
		code, _, body := send(t, http.DefaultClient, r)
		return code, body
	}
	if code, body := ask("", "0"); code != 401 {
		t.Errorf("without the key: %d %s", code, body)
	}
	if code, body := ask(waitKey, "0"); code != 200 || body != "new-mail" {
		t.Errorf("with a new mail: %d %q", code, body)
	}

	for _, w := range []string{waitKey, "mw_", "parcel", "PARCEL", "ann", "shop@", "Forwarded", "ebra", "owner", "eyJ"} {
		if strings.Contains(logged.String(), w) {
			t.Errorf("the log has %q: %s", w, logged.String())
		}
	}

	// A client that listens for changed tools keeps its request open until it leaves. The
	// server ends all the same, and answers it first.
	r, _ = http.NewRequest("POST", url+"/mcp/mail", strings.NewReader(`{"jsonrpc": "2.0", "id": 1,
		"method": "subscriptions/listen", "params": {"notifications": {"toolsListChanged": true}, "_meta": {
		"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {},
		"io.modelcontextprotocol/clientInfo": {"name": "test", "version": "1"}}}}`))
	for k, v := range map[string]string{
		"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
		"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "subscriptions/listen",
	} {
		r.Header.Set(k, v)
	}
	open, err := (&http.Client{Transport: token("owner", "mail")}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Body.Close()
	stream := bufio.NewReader(open.Body)
	for got := ""; !strings.Contains(got, "subscriptions/acknowledged"); {
		line, err := stream.ReadString('\n')
		if got += line; err != nil {
			t.Fatalf("status %d, no acknowledgement: %v\n%s", open.StatusCode, err, got)
		}
	}
	waited := make(chan int, 1)
	go func() {
		code, _ := ask(waitKey, "50")
		waited <- code
	}()
	time.Sleep(300 * time.Millisecond)
	begin := time.Now()
	stop()
	select {
	case err := <-served:
		if err != nil || time.Since(begin) > 5*time.Second {
			t.Fatalf("stopped after %v: %v", time.Since(begin), err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server doesn't stop")
	}
	if code := <-waited; code != 204 {
		t.Errorf("the waiting request ended with %d", code)
	}
	if rest, err := io.ReadAll(stream); err != nil || !strings.Contains(string(rest), `"result"`) {
		t.Errorf("the open request ended with %q, %v", rest, err)
	}
}

func send(t *testing.T, c *http.Client, r *http.Request) (int, http.Header, string) {
	t.Helper()
	res, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res.Header, string(b)
}

func TestPublicURL(t *testing.T) {
	for _, u := range []string{"", "/mcp/mail", "https://api.example.com", "https://api.example.com/", "https://api.example.com/mcp/mail/"} {
		cfg := auth.Config{Issuer: "https://auth.example.com/", Audience: u, Groups: []string{"mail"}, Subjects: []string{"owner"}}
		err := addMCP(t.Context(), http.NewServeMux(), nil, nil, nil, slog.New(slog.DiscardHandler), cfg, func(*jwt.Token) (any, error) { return nil, nil })
		if err == nil {
			t.Errorf("PUBLIC_URL %q was taken", u)
		}
	}
}

func TestSendingSettings(t *testing.T) {
	log := slog.New(slog.DiscardHandler)
	if out, page, err := sending(nil, nil, nil, log); out != nil || page != nil || err != nil {
		t.Errorf("on without OUTBOX_URL: %v", err)
	}
	all := map[string]string{"OUTBOX_URL": "https://outbox.example.com/", "MAILBOX": "agent@mail.example.com", "SENDER": "agent@example.net",
		"SIMPLELOGIN_API_KEY": "k", "SMTP_ADDR": "smtp.example.com:2525", "SMTP_USERNAME": "u", "SMTP_PASSWORD": "p"}
	for k, v := range all {
		t.Setenv(k, v)
	}
	out, page, err := sending(nil, []string{"owner"}, nil, log)
	if err != nil || page == nil || out.URL != "https://outbox.example.com" || out.Sender != "agent@example.net" {
		t.Errorf("%+v, %v", out, err)
	}
	if _, _, err := sending(nil, nil, nil, log); err == nil {
		t.Error("on without an owner")
	}
	for _, k := range []string{"SENDER", "SIMPLELOGIN_API_KEY", "SMTP_ADDR", "SMTP_USERNAME", "SMTP_PASSWORD"} {
		t.Setenv(k, "")
		if _, _, err := sending(nil, []string{"owner"}, nil, log); err == nil || !strings.Contains(err.Error(), k) {
			t.Errorf("without %s: %v", k, err)
		}
		t.Setenv(k, all[k])
	}
}

// When one site can't go on, the other stops too, and the service is started again.
func TestServeAll(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	log := slog.New(slog.DiscardHandler)
	if err := serveAll(t.Context(), []site{{"127.0.0.1:0", nil}, {taken.Addr().String(), nil}}, time.Second, log); err == nil {
		t.Error("runs without one of its ports")
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if err := serveAll(ctx, []site{{"127.0.0.1:0", nil}, {"127.0.0.1:0", nil}}, time.Second, log); err != nil {
		t.Error(err)
	}
}

func TestHoldUnknown(t *testing.T) {
	for _, c := range []struct {
		what, page string
		hold, ok   bool
	}{{"", "", false, true}, {"show", "x", false, true}, {"hold", "https://outbox.example.com", true, true}, {"hold", "", false, false}, {"Hold", "x", false, false}} {
		t.Setenv("UNKNOWN_SENDERS", c.what)
		t.Setenv("OUTBOX_URL", c.page)
		if hold, err := holdUnknown(); hold != c.hold || (err == nil) != c.ok {
			t.Errorf("%q: %v %v", c.what, hold, err)
		}
	}
}
