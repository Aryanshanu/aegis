package main

import (
	"bytes"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
)

var terminalCodesRE = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b\[[0-?]*[ -/]*[@-~]|\x1b[ -/]*[0-~]?|[\x00-\x08\x0a-\x1f\x7f-\x{9f}]`)

// labelledStderr passes the server's stderr on line by line, labelled and without terminal codes, so that it cannot pass
// for a message from Sentinel or paint over one.
type labelledStderr struct {
	label string
	out   io.Writer
	mu    sync.Mutex
	buf   []byte
}

func (l *labelledStderr) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexAny(l.buf, "\r\n")
		if i < 0 && len(l.buf) < 65536 {
			return len(p), nil
		}
		line := l.buf
		if i >= 0 {
			line, l.buf = l.buf[:i], l.buf[i+1:]
		} else {
			l.buf = nil
		}
		l.print(line)
	}
}

func (l *labelledStderr) print(line []byte) {
	text := strings.NewReplacer("\u2028", " ", "\u2029", " ").Replace(strings.ToValidUTF8(string(line), "\ufffd"))
	if text = terminalCodesRE.ReplaceAllString(text, ""); text != "" {
		fmt.Fprintf(l.out, "[server %s] %s\n", slugify(l.label), text)
	}
}

func (l *labelledStderr) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 {
		l.print(l.buf)
		l.buf = nil
	}
}
