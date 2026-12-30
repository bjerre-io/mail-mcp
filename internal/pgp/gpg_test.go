package pgp

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What GnuPG signs, as mail programs have it do.
func TestGnuPG(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not in PATH")
	}
	home, err := os.MkdirTemp("", "gpg") // short: its socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run()
		os.RemoveAll(home)
	})
	gpg := func(args ...string) []byte {
		t.Helper()
		out, err := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...).Output()
		if err != nil {
			t.Fatalf("gpg %v: %v", args, err)
		}
		return out
	}
	for _, algo := range []string{"ed25519", "rsa2048"} {
		who := algo + "@example.org"
		gpg("--quick-gen-key", who, algo, "sign", "1d")
		var fp string
		for _, l := range strings.Split(string(gpg("--with-colons", "--list-keys", who)), "\n") {
			if f := strings.Split(l, ":"); f[0] == "fpr" && fp == "" {
				fp = f[9]
			}
		}
		k, err := ReadKey(gpg("--armor", "--export", who), fp)
		if err != nil {
			t.Fatal(err)
		}
		what := strings.Replace(inner, "Lunch", "Grüße, Lunch", 1)
		file := filepath.Join(home, "what")
		if err := os.WriteFile(file, []byte(what), 0o600); err != nil {
			t.Fatal(err)
		}
		// The other direction: GnuPG checks what is signed here, with a key it made.
		signer, err := ReadSigner(gpg("--armor", "--export-secret-keys", who), fp)
		if err != nil {
			t.Fatal(err)
		}
		if d := time.Until(signer.Until); d < 22*time.Hour || d > 25*time.Hour || strings.ReplaceAll(signer.Fingerprint, " ", "") != fp {
			t.Errorf("%s: %+v", algo, signer)
		}
		ours, err := signer.Sign([]byte(what), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file+".asc", ours, 0o600); err != nil {
			t.Fatal(err)
		}
		gpg("--verify", file+".asc", file)
		if _, err := signer.Sign([]byte(what), time.Now().Add(48*time.Hour)); err == nil {
			t.Errorf("%s: an expired key signs", algo)
		}
		for _, mode := range [][]string{nil, {"--textmode"}} {
			sig := string(gpg(append(mode, "--local-user", who, "--armor", "--output", "-", "--detach-sign", file)...))
			if r := k.Check([]byte(mail(what, sig)), time.Now()); r.Verdict != Owner {
				t.Errorf("%s %v: %s", algo, mode, r.Verdict)
			}
			if r := k.Check([]byte(mail(strings.Replace(what, "Friday", "Monday", 1), sig)), time.Now()); r.Verdict != Bad {
				t.Errorf("%s %v, changed: %s", algo, mode, r.Verdict)
			}
		}
	}
}
