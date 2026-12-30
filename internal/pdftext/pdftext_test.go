package pdftext

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	Main()
	os.Exit(m.Run())
}

func TestText(t *testing.T) {
	data, err := os.ReadFile("testdata/sample.pdf")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Text(t.Context(), data)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Page 1 of 2", "Grüße from the café", "Total: 42 €", "Page 2 of 2", "The end"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in %q", want, got)
		}
	}
	// Cut off or damaged anywhere, it must end, with or without a text.
	for i := range 8 {
		start := time.Now()
		cut := bytes.Clone(data[:len(data)*(i+1)/9])
		Text(t.Context(), cut)
		broken := bytes.Clone(data)
		for j := i * 7; j < len(broken); j += 97 {
			broken[j] ^= 0x15
		}
		Text(t.Context(), broken)
		if d := time.Since(start); d > 2*timeout {
			t.Errorf("%d: took %s", i, d)
		}
	}
	if _, err := Text(t.Context(), []byte("%PDF-1.7 nothing")); err != ErrUnreadable {
		t.Error(err)
	}
}

// A page that unpacks to far more than the memory it may use ends the process, not us.
func TestBomb(t *testing.T) {
	var z bytes.Buffer
	w, _ := zlib.NewWriterLevel(&z, 9)
	chunk := bytes.Repeat([]byte("(aaaaaaaaaaaaaaaaaaaaaaaaaaaa) "), 1<<15)
	for range 1500 { // 1.5 GB
		w.Write(chunk)
	}
	w.Close()
	var b bytes.Buffer
	var at []int
	obj := func(s string) { at = append(at, b.Len()); fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", len(at), s) }
	b.WriteString("%PDF-1.4\n")
	obj("<</Type/Catalog/Pages 2 0 R>>")
	obj("<</Type/Pages/Kids[3 0 R]/Count 1>>")
	obj("<</Type/Page/Parent 2 0 R/Contents 4 0 R/MediaBox[0 0 9 9]>>")
	obj(fmt.Sprintf("<</Filter/FlateDecode/Length %d>>\nstream\n%s\nendstream", z.Len(), z.String()))
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 5\n0000000000 65535 f \n")
	for _, a := range at {
		fmt.Fprintf(&b, "%010d 00000 n \n", a)
	}
	fmt.Fprintf(&b, "trailer\n<</Size 5/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n", x)
	start := time.Now()
	s, err := Text(t.Context(), b.Bytes())
	t.Logf("%d bytes of PDF: %d bytes, %v, %s", b.Len(), len(s), err, time.Since(start))
	if time.Since(start) > timeout+2*time.Second {
		t.Error("it wasn't ended")
	}
}
