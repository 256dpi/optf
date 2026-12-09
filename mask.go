package main

import (
	"bytes"
	"io"
	"sort"
	"strings"
	"sync"
	"time"
)

// concealed replaces a secret in the output.
const concealed = "<concealed by optf>"

// minSecret is the shortest value masked: shorter ones would garble the output
// without hiding anything worth hiding.
const minSecret = 4

// idleFlush is how long a held-back tail waits for the rest of a possible
// secret before it is written as it is, so a prompt is never held back.
const idleFlush = 100 * time.Millisecond

// Masker writes through to an output and replaces every secret value in it.
// A tail that could be the start of a secret is held back until the next
// write shows whether it is, or until the output has been idle for a moment.
type Masker struct {
	out     io.Writer
	index   map[byte][][]byte
	mutex   sync.Mutex
	pending []byte
	gen     uint64
	err     error
}

// NewMasker returns a masker for the secret values. A value with newlines is
// also masked with carriage returns before them, as a terminal shows it.
func NewMasker(out io.Writer, values []string) *Masker {
	// prepare masker
	m := &Masker{
		out:   out,
		index: map[byte][][]byte{},
	}

	// index values by their first byte
	seen := map[string]bool{}
	add := func(value string) {
		if len(value) < minSecret || seen[value] {
			return
		}
		seen[value] = true
		m.index[value[0]] = append(m.index[value[0]], []byte(value))
	}
	for _, value := range values {
		add(value)
		if strings.Contains(value, "\n") {
			add(strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\n", "\r\n"))
		}
	}

	// try the longest values first
	for _, list := range m.index {
		sort.Slice(list, func(i, j int) bool {
			return len(list[i]) > len(list[j])
		})
	}

	return m
}

// Write implements the io.Writer interface.
func (m *Masker) Write(p []byte) (int, error) {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	// check error
	if m.err != nil {
		return 0, m.err
	}

	// add data and write what is safe
	m.pending = append(m.pending, p...)
	m.gen++
	m.emit(false)

	// flush a held-back tail if nothing follows
	if len(m.pending) > 0 {
		gen := m.gen
		time.AfterFunc(idleFlush, func() {
			m.mutex.Lock()
			defer m.mutex.Unlock()
			if m.gen == gen {
				m.emit(true)
			}
		})
	}

	return len(p), m.err
}

// Flush writes a held-back tail.
func (m *Masker) Flush() error {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	// write tail
	m.gen++
	m.emit(true)

	return m.err
}

func (m *Masker) emit(flush bool) {
	// mask pending data
	out := make([]byte, 0, len(m.pending))
	i := 0
scan:
	for i < len(m.pending) {
		rest := m.pending[i:]
		for _, value := range m.index[rest[0]] {
			if bytes.HasPrefix(rest, value) {
				out = append(out, concealed...)
				i += len(value)
				continue scan
			}
			if !flush && len(rest) < len(value) && bytes.HasPrefix(value, rest) {
				break scan
			}
		}
		out = append(out, rest[0])
		i++
	}

	// keep the held-back tail
	m.pending = append(m.pending[:0], m.pending[i:]...)

	// write masked data
	if len(out) > 0 && m.err == nil {
		_, m.err = m.out.Write(out)
	}
}
