package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	issuer   = "https://auth.example.com/auth/v1/"
	resource = "https://api.example.com/mcp/mail"
	metadata = "https://api.example.com/.well-known/oauth-protected-resource/mcp/mail"
	owner    = "owner-id"
)

var (
	quiet = slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg   = Config{Issuer: issuer, Audience: resource, Groups: []string{"mail"}, Subjects: []string{owner}}
)

func newKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestMiddleware(t *testing.T) {
	key, other := newKey(t), newKey(t)
	v, err := New(context.Background(), cfg, func(*jwt.Token) (any, error) { return &key.PublicKey, nil }, quiet)
	if err != nil {
		t.Fatal(err)
	}
	reached := false
	h := v.Middleware(metadata)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))

	now := time.Now()
	token := func(change func(jwt.MapClaims), method jwt.SigningMethod, k any) string {
		c := jwt.MapClaims{
			"iss": issuer, "aud": []string{resource}, "sub": owner, "typ": "Bearer", "groups": []string{"other", "mail"},
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(),
		}
		if change != nil {
			change(c)
		}
		s, err := jwt.NewWithClaims(method, c).SignedString(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	with := func(k string, v any) string {
		return token(func(c jwt.MapClaims) { c[k] = v }, jwt.SigningMethodRS256, key)
	}
	without := func(k string) string {
		return token(func(c jwt.MapClaims) { delete(c, k) }, jwt.SigningMethodRS256, key)
	}
	good := token(nil, jwt.SigningMethodRS256, key)

	for _, c := range []struct {
		name, header string
		want         int
	}{
		{"the owner", "Bearer " + good, 200},
		{"just expired, within the leeway", "Bearer " + with("exp", now.Add(-30*time.Second).Unix()), 200},
		{"no token", "", 401},
		{"no scheme", good, 401},
		{"Basic", "Basic " + good, 401},
		{"rubbish", "Bearer rubbish", 401},
		{"changed", "Bearer " + good[:len(good)-8] + "AAAAAAAA", 401},
		{"another key", "Bearer " + token(nil, jwt.SigningMethodRS256, other), 401},
		{"no signature", "Bearer " + token(nil, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType), 401},
		{"signed with a shared secret", "Bearer " + token(nil, jwt.SigningMethodHS256, []byte("secret")), 401},
		{"expired", "Bearer " + with("exp", now.Add(-2*time.Minute).Unix()), 401},
		{"no expiry", "Bearer " + without("exp"), 401},
		{"not valid yet", "Bearer " + with("nbf", now.Add(2*time.Minute).Unix()), 401},
		{"another issuer", "Bearer " + with("iss", "https://evil.example.com/"), 401},
		{"another server", "Bearer " + with("aud", []string{"https://api.example.com/mcp/sxsw"}), 401},
		{"no audience", "Bearer " + without("aud"), 401},
		{"an ID token", "Bearer " + with("typ", "Id"), 401},
		{"no type", "Bearer " + without("typ"), 401},
		{"no person", "Bearer " + without("sub"), 401},
		{"no groups", "Bearer " + without("groups"), 403},
		{"another group", "Bearer " + with("groups", []string{"mail-approve", "sxsw"}), 403},
		{"another person in the group", "Bearer " + with("sub", "somebody"), 403},
		{"the owner in capitals", "Bearer " + with("sub", strings.ToUpper(owner)), 403},
	} {
		reached = false
		r := httptest.NewRequest("POST", "/mcp/mail", nil)
		if c.header != "" {
			r.Header.Set("Authorization", c.header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want || reached != (c.want == 200) {
			t.Errorf("%s: %d, reached %v; want %d", c.name, w.Code, reached, c.want)
		}
		if ch := w.Header().Get("WWW-Authenticate"); c.want != 200 && !strings.Contains(ch, `resource_metadata="`+metadata+`"`) {
			t.Errorf("%s: the answer doesn't name the metadata: %q", c.name, ch)
		}
	}
}

// Without one of these every token, or none, would do.
func TestIncomplete(t *testing.T) {
	keys := func(*jwt.Token) (any, error) { return nil, nil }
	for name, change := range map[string]func(*Config){
		"issuer":   func(c *Config) { c.Issuer = "" },
		"audience": func(c *Config) { c.Audience = "" },
		"groups":   func(c *Config) { c.Groups = nil },
		"subjects": func(c *Config) { c.Subjects = nil },
	} {
		c := cfg
		change(&c)
		if _, err := New(context.Background(), c, keys, quiet); err == nil {
			t.Errorf("no %s, but it started", name)
		}
	}
}

// The issuer being away must not keep the server from starting: it also receives mail.
func TestIssuerAway(t *testing.T) {
	c := cfg
	c.JWKSURL = "http://127.0.0.1:1/certs"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v, err := New(ctx, c, nil, quiet)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer, "aud": resource, "sub": owner, "typ": "Bearer", "exp": time.Now().Add(time.Minute).Unix(),
	}).SignedString(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.parse(tok); err == nil {
		t.Error("a token passed without the issuer's keys")
	}
}
