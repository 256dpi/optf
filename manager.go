package main

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"
)

// ErrConflict reports that the document changed in 1Password since optf last
// read or wrote it.
var ErrConflict = errors.New("the document changed in 1Password since this run read it: another run or optf sec wrote it in between, so optf refuses to overwrite it")

// TransientError is a store's error that may go away when the call is
// repeated, such as a lost connection.
type TransientError struct {
	Err error
}

// Error implements the error interface.
func (e *TransientError) Error() string {
	return e.Err.Error()
}

// Unwrap returns the error itself.
func (e *TransientError) Unwrap() error {
	return e.Err
}

// retryDelays are the pauses before a failed call to the store is repeated,
// three minutes in all.
var retryDelays = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	4 * time.Second,
	8 * time.Second,
	15 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
	30 * time.Second,
}

// Store keeps a document's bytes. A revision names what it holds: every write
// changes it, and it is empty while the document does not exist.
type Store interface {
	// Revision returns the document's revision without reading its bytes.
	Revision(ctx context.Context) (string, error)

	// Load returns the document's bytes and their revision.
	Load(ctx context.Context) ([]byte, string, error)

	// Save writes the document's bytes, creating the document if needed, and
	// returns their revision.
	Save(ctx context.Context, data []byte) (string, error)
}

// Manager reads and writes a document through a store, repeating calls that
// fail for a transient reason. It remembers the revision and the header it
// last read or wrote, so a write can tell whether another one came in between,
// and reads the document again only if its revision changed.
type Manager struct {
	store    Store
	logf     func(format string, args ...any)
	mutex    sync.Mutex
	doc      *Document
	header   []byte
	revision string

	// attempt is the header of a failed write, which may have reached the
	// store all the same, with only its response lost.
	attempt []byte
}

// NewManager returns a manager for a store, which logs the calls it repeats.
func NewManager(store Store, logf func(format string, args ...any)) *Manager {
	return &Manager{
		store: store,
		logf:  logf,
		doc:   NewDocument(),
	}
}

// Load reads the document, and returns it and whether it exists.
func (m *Manager) Load(ctx context.Context) (*Document, bool, error) {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	// read document
	err := m.retry(ctx, "reading", func() error {
		return m.read(ctx, false)
	})
	if err != nil {
		return nil, false, err
	}

	return m.doc, m.revision != "", nil
}

// Document returns the document as last read or written. It is not to be
// modified: an update works on a copy.
func (m *Manager) Document() *Document {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	return m.doc
}

// Update lets fn change a copy of the current document and writes it if fn
// reports a change. With check, it returns ErrConflict if the document is not
// the one last read or written: another write came in between. 1Password has
// no compare-and-swap, so a short window between the check and the write
// remains.
func (m *Manager) Update(ctx context.Context, check bool, fn func(doc *Document) (bool, error)) error {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	// get current document
	err := m.retry(ctx, "reading", func() error {
		return m.refresh(ctx, check)
	})
	if err != nil {
		return err
	}

	// apply change
	doc := m.doc.Clone()
	changed, err := fn(doc)
	if err != nil || !changed {
		return err
	}

	// encode document
	data, err := doc.Encode()
	if err != nil {
		return err
	}
	header := headerOf(data)

	// write document
	first := true
	return m.retry(ctx, "writing", func() error {
		// before another attempt, see if the last one arrived after all, or
		// another write came in between
		if !first {
			err := m.refresh(ctx, true)
			if err != nil || bytes.Equal(m.header, header) {
				return err
			}
		}
		first = false

		// save document
		m.attempt = header
		revision, err := m.store.Save(ctx, data)
		if err != nil {
			return err
		}

		// remember document, which is not modified from here on
		m.remember(doc, header, revision)

		return nil
	})
}

// refresh reads the document again if its revision changed.
func (m *Manager) refresh(ctx context.Context, check bool) error {
	revision, err := m.store.Revision(ctx)
	if err != nil || revision == m.revision {
		return err
	}
	return m.read(ctx, check)
}

func (m *Manager) read(ctx context.Context, check bool) error {
	// load document
	data, revision, err := m.store.Load(ctx)
	if err != nil {
		return err
	}
	header := headerOf(data)

	// check for another write, which an own one that seemed to fail is not
	if check {
		same := (revision == "") == (m.revision == "") && bytes.Equal(header, m.header)
		own := m.attempt != nil && bytes.Equal(header, m.attempt)
		if !same && !own {
			return ErrConflict
		}
	}

	// parse document
	doc, err := ParseDocument(data)
	if err != nil {
		return err
	}

	// remember document
	m.remember(doc, header, revision)

	return nil
}

func (m *Manager) remember(doc *Document, header []byte, revision string) {
	m.doc = doc
	m.header = header
	m.revision = revision
	m.attempt = nil
}

// retry calls fn until it succeeds, fails for good or has been repeated after
// every one of the delays.
func (m *Manager) retry(ctx context.Context, action string, fn func() error) error {
	for i := 0; ; i++ {
		// call function
		err := fn()
		if err == nil {
			if i > 0 {
				m.logf("%s the document worked on attempt %d", action, i+1)
			}
			return nil
		}

		// give up on other errors and after the last delay
		var transient *TransientError
		if !errors.As(err, &transient) || i == len(retryDelays) {
			return err
		}

		// wait
		m.logf("%s the document failed, trying again in %s: %s", action, retryDelays[i], err)
		select {
		case <-time.After(retryDelays[i]):
		case <-ctx.Done():
			return err
		}
	}
}
