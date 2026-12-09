package main

import (
	"bytes"
	"context"
	"errors"
	"sync"
)

// ErrConflict reports that the document changed in 1Password since optf last
// read or wrote it.
var ErrConflict = errors.New("the document changed in 1Password since this run read it: another run or optf sec wrote it in between, so optf refuses to overwrite it")

// Store keeps a document's bytes.
type Store interface {
	// Load returns the document's bytes, and whether the document exists.
	Load(ctx context.Context) ([]byte, bool, error)

	// Save writes the document's bytes, creating the document if needed.
	Save(ctx context.Context, data []byte) error
}

// Manager reads and writes a document through a store. It remembers the
// header it last read or wrote, so a write can tell whether another one came
// in between.
type Manager struct {
	store  Store
	mutex  sync.Mutex
	doc    *Document
	header []byte
	exists bool
}

// NewManager returns a manager for a store.
func NewManager(store Store) *Manager {
	return &Manager{
		store: store,
		doc:   NewDocument(),
	}
}

// Load reads the document, and returns it and whether it exists.
func (m *Manager) Load(ctx context.Context) (*Document, bool, error) {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	// load document
	data, exists, err := m.store.Load(ctx)
	if err != nil {
		return nil, false, err
	}

	// parse document
	doc, err := ParseDocument(data)
	if err != nil {
		return nil, false, err
	}

	// remember document
	m.doc = doc
	m.header = headerOf(data)
	m.exists = exists

	return doc, exists, nil
}

// Document returns the document as last read or written. It is not to be
// modified: an update works on a copy read anew.
func (m *Manager) Document() *Document {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	return m.doc
}

// Update reads the document anew, lets fn change it and writes it if fn
// reports a change. With check, it first compares the header read with the
// one last read or written, and returns ErrConflict if they differ: another
// write came in between. 1Password has no compare-and-swap, so a short window
// between the check and the write remains.
func (m *Manager) Update(ctx context.Context, check bool, fn func(doc *Document) (bool, error)) error {
	// acquire mutex
	m.mutex.Lock()
	defer m.mutex.Unlock()

	// load document
	data, exists, err := m.store.Load(ctx)
	if err != nil {
		return err
	}

	// check for another write
	if check && (exists != m.exists || !bytes.Equal(headerOf(data), m.header)) {
		return ErrConflict
	}

	// parse document
	doc, err := ParseDocument(data)
	if err != nil {
		return err
	}

	// apply change
	changed, err := fn(doc)
	if err != nil {
		return err
	}

	// save document if changed
	if changed {
		data, err = doc.Encode()
		if err != nil {
			return err
		}
		err = m.store.Save(ctx, data)
		if err != nil {
			return err
		}
		exists = true
	}

	// remember document, which is not modified from here on
	m.doc = doc
	m.header = headerOf(data)
	m.exists = exists

	return nil
}
