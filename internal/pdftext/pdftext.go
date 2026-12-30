// Package pdftext reads the text of a PDF. PDFs come from anybody and the format is
// intricate, so a process of its own does it, this same program started again: without the
// service's environment, with little memory, and ended after a few seconds. Whatever a PDF
// does to it, the mailbox goes on.
package pdftext

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/ledongthuc/pdf"
)

const (
	command  = "pdf-text" // the program's argument
	timeout  = 10 * time.Second
	memory   = 128 << 20 // bytes
	maxPages = 200
	maxText  = 1 << 20 // bytes
)

// ErrUnreadable: damaged, encrypted, too large, or it took too long.
var ErrUnreadable = errors.New("the PDF can't be read")

// Main does the reading if the program was started for that, and doesn't return then. It
// has to be the first thing in main.
func Main() {
	if len(os.Args) != 2 || os.Args[1] != command {
		return
	}
	for what, limit := range map[int]uint64{syscall.RLIMIT_DATA: memory, syscall.RLIMIT_CPU: uint64(timeout / time.Second), syscall.RLIMIT_CORE: 0} {
		if err := syscall.Setrlimit(what, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
			os.Exit(1)
		}
	}
	data, err := io.ReadAll(os.Stdin)
	if err == nil {
		err = read(os.Stdout, data)
	}
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func read(w io.Writer, data []byte) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrUnreadable
		}
	}()
	r, err := pdf.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	pages, left := r.NumPage(), maxText
	for i := 1; i <= pages && left > 0; i++ {
		if i > maxPages {
			fmt.Fprintf(w, "\n(the other %d pages are left out)\n", pages-maxPages)
			break
		}
		p := r.Page(i)
		if p.V.IsNull() {
			continue
		}
		s, err := p.GetPlainText(nil)
		if err != nil {
			s = "(this page can't be read)"
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		s = fmt.Sprintf("Page %d of %d\n%s\n\n", i, pages, s[:min(left, len(s))])
		left -= len(s)
		if _, err := io.WriteString(w, s); err != nil {
			return err
		}
	}
	return nil
}

// Text returns the text of a PDF, "" if it has none, as a scan. The error is ErrUnreadable
// unless ctx ended.
func Text(ctx context.Context, data []byte) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	c := exec.CommandContext(ctx, self, command)
	c.Env = []string{"GOMAXPROCS=1", "GOMEMLIMIT=80MiB", "GOTRACEBACK=none"}
	c.Dir = "/"
	c.Stdin = bytes.NewReader(data)
	c.WaitDelay = time.Second
	var out bytes.Buffer // read limits what it writes
	c.Stdout = &out
	if err := c.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) || ctx.Err() != nil || errors.Is(err, syscall.EPIPE) {
			return "", ErrUnreadable
		}
		return "", err // it couldn't be started
	}
	return strings.TrimSpace(out.String()), nil
}
