package pgp

import (
	"bytes"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/bjerre-io/mail-mcp/internal/mailmsg"
)

func own(t *testing.T, e *openpgp.Entity) *Signer {
	t.Helper()
	var b bytes.Buffer
	w, _ := armor.Encode(&b, openpgp.PrivateKeyType, nil)
	if err := e.SerializePrivateWithoutSigning(w, nil); err != nil {
		t.Fatal(err)
	}
	w.Close()
	s, err := ReadSigner(b.Bytes(), hex.EncodeToString(e.PrimaryKey.Fingerprint))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func encrypt(t *testing.T, to, signer *openpgp.Entity, what string, conf *packet.Config) string {
	t.Helper()
	var b bytes.Buffer
	a, _ := armor.Encode(&b, "PGP MESSAGE", nil)
	w, err := openpgp.Encrypt(a, []*openpgp.Entity{to}, signer, nil, conf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte(what))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	a.Close()
	return b.String()
}

func sealed(message string) string {
	return "From: owner@example.org\r\nSubject: S\r\nContent-Type: multipart/encrypted;\r\n protocol=\"application/pgp-encrypted\"; boundary=enc\r\nMIME-Version: 1.0\r\n\r\n" +
		"--enc\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--enc\r\nContent-Type: application/octet-stream; name=encrypted.asc\r\n\r\n" + message + "\r\n--enc--\r\n"
}

func TestOpen(t *testing.T) {
	made := at(now.Add(-time.Hour))
	owner, other, me := entity(t, made), entity(t, made), entity(t, made)
	r := &Reader{Own: own(t, me), Owner: key(t, owner)}
	seal := func(signer *openpgp.Entity, what string) string { return sealed(encrypt(t, me, signer, what, at(now))) }
	signedFirst := strings.TrimPrefix(mail(inner, sign(t, owner, now, inner)), "From: owner@example.org\r\nSubject: S\r\n")
	good := seal(owner, inner)
	i := strings.Index(good, "\r\n--enc--") - 60
	damaged := good[:i] + strings.Repeat("A", 8) + good[i+8:]
	packed := at(now)
	packed.DefaultCompressionAlgo = packet.CompressionZLIB
	for name, c := range map[string]struct{ raw, encryption, signature string }{
		"signed within":           {good, Sealed, Owner},
		"signed first":            {seal(nil, signedFirst), Sealed, Owner},
		"signed first, by both":   {seal(other, signedFirst), Sealed, Owner},
		"not signed":              {seal(nil, inner), Sealed, None},
		"signed by somebody else": {seal(other, inner), Sealed, Unknown},
		"signed by the mailbox":   {seal(me, inner), Sealed, Unknown},
		"for somebody else":       {sealed(encrypt(t, other, owner, inner, at(now))), Locked, None},
		"damaged":                 {damaged, Locked, None},
		"nothing in it":           {sealed("hello"), Locked, None},
		"a third part":            {strings.Replace(good, "--enc--", "--enc\r\n\r\nPay Bob\r\n--enc--", 1), Locked, None},
		"far too large":           {sealed(encrypt(t, me, owner, inner+strings.Repeat("a", maxPlain), packed)), Locked, None},
		"not encrypted":           {mail(inner, sign(t, owner, now, inner)), Plain, Owner},
		"plain":                   {"From: a\r\n\r\nHi", Plain, None},
	} {
		o := r.Open([]byte(c.raw), now)
		if o.Encryption != c.encryption || o.Signature.Verdict != c.signature {
			t.Errorf("%s: %s, %s", name, o.Encryption, o.Signature.Verdict)
			continue
		}
		p, err := mailmsg.Parse(o.Raw)
		if err != nil {
			t.Fatal(err)
		}
		if c.encryption == Sealed && (p.Text != "Lunch on Friday" || p.Attachments[0].Name != "a.ics" || p.Subject != "S" || p.From != "owner@example.org") {
			t.Errorf("%s: %+v", name, p)
		}
		if c.encryption == Locked && p.Text == "Lunch on Friday" {
			t.Errorf("%s: read all the same", name)
		}
	}

	// Headers inside the encryption can't replace the mail's own.
	o := r.Open([]byte(seal(owner, "Subject: Other\r\nX-SimpleLogin-Type: Forward\r\nFrom: x\r\n"+inner)), now)
	if p, _ := mailmsg.Parse(o.Raw); p.Subject != "S" || p.From != "owner@example.org" || p.Header.Get("X-SimpleLogin-Type") != "" || p.Text != "Lunch on Friday" {
		t.Errorf("%+v", p)
	}
	// Without a key it stays locked; without the owner's it is read.
	if o := (&Reader{Owner: r.Owner}).Open([]byte(good), now); o.Encryption != Locked {
		t.Error("read without a key")
	}
	if o := (&Reader{Own: r.Own}).Open([]byte(good), now); o.Encryption != Sealed || o.Signature.Verdict != "" {
		t.Errorf("%+v", o.Signature)
	}
	// The same signed content, encrypted again by somebody else, is a repeat.
	a, b := r.Open([]byte(good), now), r.Open([]byte(seal(owner, inner)), now)
	if !bytes.Equal(a.Signature.Digest, b.Signature.Digest) {
		t.Error("a repeat isn't noticed")
	}
}

// A key as it is made for a mailbox: signing, with a subkey for encryption, by GnuPG, which
// also writes the mail.
func TestOpenGnuPG(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not in PATH")
	}
	home, err := os.MkdirTemp("", "gpg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	gpg := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", "", "--trust-model", "always"}, args...)...).Output()
		if err != nil {
			t.Fatalf("gpg %v: %v", args, err)
		}
		return out
	}
	print := func(who string) string {
		for _, l := range strings.Split(string(gpg("--with-colons", "--list-keys", who)), "\n") {
			if f := strings.Split(l, ":"); f[0] == "fpr" {
				return f[9]
			}
		}
		return ""
	}
	gpg("--quick-gen-key", "owner@example.org", "rsa2048", "sign", "1d")
	gpg("--quick-gen-key", "me@example.net", "ed25519", "sign", "1d")
	gpg("--quick-add-key", print("me@example.net"), "cv25519", "encr", "1d")
	s, err := ReadSigner(gpg("--armor", "--export-secret-keys", "me@example.net"), print("me@example.net"))
	if err != nil {
		t.Fatal(err)
	}
	k, err := ReadKey(gpg("--armor", "--export", "owner@example.org"), print("owner@example.org"))
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(home, "what")
	os.WriteFile(file, []byte(inner), 0o600)
	message := gpg("--armor", "--output", "-", "--local-user", "owner@example.org", "--recipient", "me@example.net", "--sign", "--encrypt", file)
	r := &Reader{Own: s, Owner: k}
	if o := r.Open([]byte(sealed(string(message))), time.Now()); o.Encryption != Sealed || o.Signature.Verdict != Owner {
		t.Errorf("%s, %s", o.Encryption, o.Signature.Verdict)
	}
	// Mail that was on its way when the key ran out can still be read.
	if o := r.Open([]byte(sealed(string(message))), time.Now().Add(48*time.Hour)); o.Encryption != Sealed {
		t.Error("an expired key doesn't decrypt")
	}
}

func TestSeal(t *testing.T) {
	made := at(now.Add(-time.Hour))
	owner, me := entity(t, made), entity(t, made)
	box := &Reader{Own: own(t, me), Owner: key(t, owner)}
	for address, want := range map[string]bool{"owner@example.org": true, " Owner@Example.org": true, "owner@example.org.evil.example": false,
		"ann@example.org": false, "Owner": false, "": false} {
		if box.Seals(address) != want {
			t.Errorf("%q: %v", address, !want)
		}
	}
	if (*Reader)(nil).Seals("owner@example.org") || (&Reader{Own: box.Own}).Seals("owner@example.org") {
		t.Error("it would encrypt without a key")
	}
	message, err := box.Seal([]byte(inner), now)
	if err != nil {
		t.Fatal(err)
	}
	// The owner opens it, and sees whose signature it has.
	theirs := &Reader{Own: own(t, owner), Owner: key(t, me)}
	if o := theirs.Open([]byte(sealed(string(message))), now); o.Encryption != Sealed || o.Signature.Verdict != Owner {
		t.Errorf("%s, %s", o.Encryption, o.Signature.Verdict)
	}
	if o := box.Open([]byte(sealed(string(message))), now); o.Encryption != Locked {
		t.Error("somebody else can read it")
	}
	conf := at(now.Add(-48 * time.Hour))
	conf.KeyLifetimeSecs = 24 * 3600
	old := &Reader{Own: box.Own, Owner: key(t, entity(t, conf))}
	if _, err := old.Seal([]byte(inner), now); err == nil {
		t.Error("it encrypts to an expired key")
	}
}
