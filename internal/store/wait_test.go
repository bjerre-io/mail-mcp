package store

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
	"github.com/bjerre-io/mail-mcp/internal/pgtest"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), pgtest.Start(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

var letters atomic.Int64

func (s *Store) put(t *testing.T, quarantine string) int64 {
	t.Helper()
	id, fresh, err := s.Save(t.Context(), Mail{EnvelopeTo: "a@example.com", Quarantine: quarantine, Parsed: &mailmsg.Message{},
		Raw: fmt.Appendf(nil, "Subject: %d\r\n\r\n", letters.Add(1))})
	if err != nil || !fresh {
		t.Fatalf("not stored: %v", err)
	}
	return id
}

func (s *Store) do(t *testing.T, sql string) {
	t.Helper()
	if _, err := s.pool.Exec(t.Context(), sql); err != nil {
		t.Fatal(err)
	}
}

// later lets time pass: everything noted so far is that much older.
func (s *Store) later(t *testing.T, d string) {
	s.do(t, "UPDATE wake SET at = at - interval '"+d+"'")
	s.do(t, "UPDATE message SET announced_at = announced_at - interval '"+d+"'")
	s.do(t, "UPDATE outbox SET announced_at = announced_at - interval '"+d+"'")
}

func (s *Store) want(t *testing.T, what string, want bool) (again time.Duration) {
	t.Helper()
	news, again, err := s.Announce(t.Context())
	if err != nil || news != want {
		t.Fatalf("%s: announced %v, %v", what, news, err)
	}
	return again
}

func TestAnnounce(t *testing.T) {
	s := open(t)
	if again := s.want(t, "no mail", false); again != 0 {
		t.Errorf("no mail: ask again in %v", again)
	}
	first := s.put(t, "")
	s.want(t, "a new mail", true)
	s.put(t, "")
	if again := s.want(t, "too early for the next", false); again < time.Minute || again > wakeGap {
		t.Errorf("ask again in %v", again)
	}
	s.later(t, "3 minutes")
	s.want(t, "the next one, late enough", true)
	s.later(t, "3 minutes")
	s.want(t, "both announced", false)
	if ids, err := s.MarkSeen(t.Context(), []int64{first, 999}); err != nil || len(ids) != 1 || ids[0] != first {
		t.Errorf("marked %v, %v", ids, err)
	}
	s.later(t, "8 minutes") // the second one: 11 by now
	s.want(t, "not handled after ten minutes", true)
	s.later(t, "1 hour")
	s.want(t, "announced twice", false)

	if heads, _, err := s.List(t.Context(), Query{New: true, Limit: 9}); err != nil || len(heads) != 1 || heads[0].ID == first || !heads[0].New {
		t.Errorf("new: %v %v", heads, err)
	}
	if heads, _, err := s.List(t.Context(), Query{Limit: 9}); err != nil || len(heads) != 2 || heads[1].New {
		t.Errorf("all: %v %v", heads, err)
	}
}

func TestQuarantinedIsNotAnnounced(t *testing.T) {
	s := open(t)
	arrived := s.Arrived()
	held := s.put(t, "not from SimpleLogin")
	select {
	case <-arrived:
		t.Error("a quarantined mail woke those who wait")
	default:
	}
	s.want(t, "quarantined", false)
	if ids, err := s.MarkSeen(t.Context(), []int64{held}); err != nil || len(ids) != 0 {
		t.Errorf("a quarantined mail was marked: %v %v", ids, err)
	}
	s.put(t, "")
	select {
	case <-arrived:
	default:
		t.Error("nobody was woken")
	}
	s.want(t, "the other one", true)
	s.later(t, "3 minutes")
	s.do(t, "UPDATE message SET quarantine = NULL")
	s.want(t, "released, with an older number", true)
}

func TestWakesPerDay(t *testing.T) {
	s := open(t)
	s.do(t, fmt.Sprintf("INSERT INTO wake SELECT now() - interval '1 hour' FROM generate_series(1, %d)", wakesPerDay))
	s.put(t, "")
	s.want(t, "the day's wake-ups are used up", false)
	s.later(t, "23 hours")
	s.want(t, "the next day", true)
}

func TestWaitKey(t *testing.T) {
	s, ctx := open(t), t.Context()
	check := func(what, key string, want bool) {
		t.Helper()
		if ok, err := s.CheckWaitKey(ctx, key); err != nil || ok != want {
			t.Errorf("%s: %v %v", what, ok, err)
		}
	}
	const other = "mw_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	check("there is none", other, false)
	if has, err := s.HasWaitKey(ctx); has || err != nil {
		t.Errorf("a key before there is one: %v", err)
	}
	old, err := s.NewWaitKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	check("the key", old, true)
	key, err := s.NewWaitKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for what, k := range map[string]string{"the one before": old, "another": other, "empty": "", "longer": key + "x", "a line more": key + "\n"} {
		check(what, k, false)
	}
	check("the new one", key, true)
	s.believe(nil, false)
	check("from the database", key, true)
	var n int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM wait_key WHERE wait_key::text LIKE '%' || $1 || '%'", key).Scan(&n); err != nil || n != 0 {
		t.Errorf("the key itself is in the database: %v", err)
	}
	s.do(t, "DELETE FROM wait_key")
	s.believe(nil, false) // a minute later
	check("deleted", key, false)
}

// Whoever upgrades isn't told about the mail that was there; released mail counts as new.
func TestUpgrade(t *testing.T) {
	ctx, dsn := context.Background(), pgtest.Start(t)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := stdlib.OpenDBFromPool(pool)
	defer db.Close()
	goose.SetBaseFS(migrations)
	goose.SetLogger(goose.NopLogger())
	goose.SetDialect("postgres")
	if err := goose.UpToContext(ctx, db, "migrations", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO message (key, quarantine, envelope_from, envelope_to, from_header, to_header, cc_header,
		subject, message_id, in_reply_to, refs, headers, body, size)
		SELECT sha256(q::bytea), nullif(q, 'x'), '', '', '', '', '', '', '', '', '', '', '', 0 FROM unnest(ARRAY['x', 'held']) q`); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.want(t, "mail from before", false)
	s.do(t, "UPDATE message SET quarantine = NULL")
	s.want(t, "released", true)
}

func TestAnnounceDecisions(t *testing.T) {
	s, ctx := open(t), t.Context()
	sent := s.ask(t, "ann@example.org", 0)
	s.want(t, "a request waits", false)
	if _, err := s.StartSending(ctx, sent, "owner"); err != nil {
		t.Fatal(err)
	}
	s.want(t, "being sent", false)
	bell := s.Arrived()
	if err := s.EndSending(ctx, sent, Sent, ""); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bell:
	default:
		t.Error("who waits isn't told of a decision")
	}
	s.want(t, "sent", true)
	s.later(t, "11 minutes")
	s.want(t, "nobody looked", true)
	s.later(t, "1 hour")
	s.want(t, "announced twice", false)

	no := s.ask(t, "bob@example.org", 0)
	if err := s.Reject(ctx, no, "owner", "Shorter"); err != nil {
		t.Fatal(err)
	}
	if err := s.Reported(ctx, []int64{no}); err != nil {
		t.Fatal(err)
	}
	s.want(t, "the agent has seen it", false)

	// A request that failed is still the owner's to decide on.
	broken := s.ask(t, "cy@example.org", 0)
	if _, err := s.StartSending(ctx, broken, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := s.EndSending(ctx, broken, Failed, "refused"); err != nil {
		t.Fatal(err)
	}
	s.want(t, "failed", false)

	// A flood of mail uses up the day; a decision still gets through.
	s.do(t, "INSERT INTO wake SELECT now() - interval '1 hour' FROM generate_series(1, 60)")
	s.put(t, "")
	s.want(t, "too many wake-ups for mail", false)
	if err := s.Reject(ctx, broken, "owner", ""); err != nil {
		t.Fatal(err)
	}
	s.want(t, "a decision after a flood", true)
}

func TestAnnounceRewrite(t *testing.T) {
	s, ctx := open(t), t.Context()
	s.put(t, "")
	s.want(t, "a mail", true)
	// Two rounds, right after the last wake-up.
	one := s.ask(t, "ann@example.org", 0)
	if err := s.Rewrite(ctx, one, "owner", "Shorter"); err != nil {
		t.Fatal(err)
	}
	s.want(t, "a rewrite", true)
	if again := s.want(t, "the same one", false); again == 0 {
		t.Error("the gap is forgotten")
	}
	if err := s.Reported(ctx, []int64{one}); err != nil || s.state(t, one, Rewrite).ReportedAt == nil {
		t.Errorf("not noted as told: %v", err)
	}
	asked := s.state(t, one, Rewrite)
	if asked.Action != "rewrite" || asked.DecidedBy != "owner" || asked.DecisionID == "" {
		t.Errorf("the decision isn't kept: %+v", asked)
	}
	two := s.ask(t, "ann@example.org", one)
	if r := s.state(t, one, Replaced); r.DecisionID != asked.DecisionID || !r.DecidedAt.Equal(*asked.DecidedAt) {
		t.Error("the decision is lost when the agent has followed it")
	}
	if s.state(t, one, Replaced).ReplacedBy != two || s.state(t, two, Waiting).Replaces != one {
		t.Error("the versions don't know each other")
	}
	if err := s.Rewrite(ctx, two, "owner", "Shorter still"); err != nil {
		t.Fatal(err)
	}
	s.want(t, "the second round", true)
	if _, err := s.StartSending(ctx, two, "owner"); err != ErrState {
		t.Errorf("sent while it is rewritten: %v", err)
	}
	// Given up: the agent hears that too, and the note stays.
	before := s.state(t, two, Rewrite).DecisionID
	if err := s.Reject(ctx, two, "owner", ""); err != nil || s.state(t, two, Rejected).Note != "Shorter still" {
		t.Error(err)
	}
	s.later(t, "3 minutes")
	s.want(t, "given up", true)
	if i := s.state(t, two, Rejected); i.Action != "reject" || i.DecisionID == before {
		t.Error("another decision has the same id")
	}
}
