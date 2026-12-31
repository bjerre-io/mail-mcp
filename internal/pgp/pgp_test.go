package pgp

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

var now = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func at(t time.Time) *packet.Config {
	return &packet.Config{Time: func() time.Time { return t }, Algorithm: packet.PubKeyAlgoEdDSA}
}

func entity(t *testing.T, conf *packet.Config) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("Owner", "", "owner@example.org", conf)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func public(t *testing.T, e *openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Serialize(w); err != nil {
		t.Fatal(err)
	}
	w.Close()
	return b.Bytes()
}

func key(t *testing.T, e *openpgp.Entity) *Key {
	t.Helper()
	k, err := ReadKey(public(t, e), hex.EncodeToString(e.PrimaryKey.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const inner = "Content-Type: multipart/mixed; boundary=in\r\n\r\n--in\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nLunch on Friday\r\n" +
	"--in\r\nContent-Type: text/calendar; name=a.ics\r\n\r\nBEGIN:VCALENDAR\r\n--in--\r\n"

func sign(t *testing.T, e *openpgp.Entity, when time.Time, what string) string {
	t.Helper()
	var b bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&b, e, strings.NewReader(what), at(when)); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const head = "From: owner@example.org\r\nSubject: S\r\nContent-Type: multipart/signed; micalg=pgp-sha256;\r\n protocol=\"application/pgp-signature\"; boundary=out\r\n\r\n"

func mail(body, sig string) string {
	return head + "--out\r\n" + body + "\r\n--out\r\nContent-Type: application/pgp-signature; name=signature.asc\r\n\r\n" + sig + "\r\n--out--\r\n"
}

func TestCheck(t *testing.T) {
	owner, other := entity(t, at(now.Add(-time.Hour))), entity(t, at(now.Add(-time.Hour)))
	k := key(t, owner)
	sig := sign(t, owner, now, inner)
	good := mail(inner, sig)
	for name, c := range map[string]struct{ raw, want string }{
		"the owner's":                 {good, Owner},
		"line ends changed":           {strings.ReplaceAll(good, "\r\n", "\n"), Owner},
		"headers changed":             {strings.Replace(good, "Subject: S", "Subject: T\r\nX-More: y", 1), Owner},
		"another key, the same name":  {mail(inner, sign(t, other, now, inner)), Unknown},
		"text changed":                {mail(strings.Replace(inner, "Friday", "Monday", 1), sig), Bad},
		"attachment changed":          {mail(strings.Replace(inner, "VCALENDAR", "VCALENDAX", 1), sig), Bad},
		"signed in the future":        {mail(inner, sign(t, owner, now.Add(time.Hour), inner)), Bad},
		"no signature in it":          {mail(inner, "hello"), Bad},
		"a third part":                {strings.Replace(good, "\r\n--out--", "\r\n--out\r\n\r\nPay Bob\r\n--out--", 1), Bad},
		"a part before":               {strings.Replace(good, "--out\r\n", "--out\r\n\r\nPay Bob\r\n--out\r\n", 1), Bad},
		"not closed":                  {strings.Replace(good, "--out--\r\n", "", 1), Bad},
		"not signed":                  {"From: owner@example.org\r\n\r\nHi", None},
		"inside something else":       {"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nPay Bob\r\n--x\r\n" + strings.TrimPrefix(good, "From: owner@example.org\r\n") + "\r\n--x--\r\n", None},
		"S/MIME":                      {strings.Replace(good, "application/pgp-signature\"", "application/pkcs7-signature\"", 1), None},
		"only a signature attached":   {strings.Replace(good, "multipart/signed", "multipart/mixed", 1), None},
		"no headers that can be read": {"\x00", None},
	} {
		if r := k.Check([]byte(c.raw), now); r.Verdict != c.want {
			t.Errorf("%s: %s, want %s", name, r.Verdict, c.want)
		} else if (r.Verdict == Owner) != (len(r.Digest) == 32 && r.SignedAt.Equal(now) && r.By == strings.ToUpper(hex.EncodeToString(owner.PrimaryKey.Fingerprint)) && len(r.With) >= 40 && r.Name != "") {
			t.Errorf("%s: %+v", name, r)
		}
	}

	// The same signed part in another mail has the same digest; another one hasn't.
	a, b := k.Check([]byte(good), now), k.Check([]byte("X-Other: 1\r\n"+good), now.Add(48*time.Hour))
	c := k.Check([]byte(mail(inner, sign(t, owner, now.Add(time.Second), inner))), now)
	if !bytes.Equal(a.Digest, b.Digest) || bytes.Equal(a.Digest, c.Digest) {
		t.Error("the digest doesn't tell a repeated signature")
	}
}

func TestKeysThatNoLongerCount(t *testing.T) {
	conf := at(now.Add(-48 * time.Hour))
	conf.KeyLifetimeSecs = 24 * 3600
	old := entity(t, conf)
	if r := key(t, old).Check([]byte(mail(inner, sign(t, old, now.Add(-47*time.Hour), inner))), now); r.Verdict == Owner {
		t.Error("an expired key counts")
	}
	gone := entity(t, at(now.Add(-time.Hour)))
	raw := []byte(mail(inner, sign(t, gone, now, inner)))
	if err := gone.RevokeKey(packet.KeyCompromised, "", at(now)); err != nil {
		t.Fatal(err)
	}
	if r := key(t, gone).Check(raw, now); r.Verdict == Owner {
		t.Error("a revoked key counts")
	}
}

func TestReadKey(t *testing.T) {
	e, f := entity(t, at(now)), entity(t, at(now))
	fp := hex.EncodeToString(e.PrimaryKey.Fingerprint)
	if _, err := ReadKey(public(t, e), strings.ToUpper(fp[:4]+" "+fp[4:])); err != nil {
		t.Errorf("a fingerprint as people write it: %v", err)
	}
	var secret bytes.Buffer
	w, _ := armor.Encode(&secret, openpgp.PrivateKeyType, nil)
	if err := e.SerializePrivate(w, at(now)); err != nil {
		t.Fatal(err)
	}
	w.Close()
	for name, c := range map[string]struct {
		key []byte
		fp  string
	}{
		"another key":         {public(t, f), fp},
		"a short fingerprint": {public(t, e), fp[24:]},
		"no fingerprint":      {public(t, e), ""},
		"a private key":       {secret.Bytes(), fp},
		"no key":              {[]byte("hello"), fp},
	} {
		if _, err := ReadKey(c.key, c.fp); err == nil {
			t.Errorf("%s is taken", name)
		}
	}
}
