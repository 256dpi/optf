package main

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// memoryStore keeps a document in memory, in place of 1Password.
type memoryStore struct {
	mutex  sync.Mutex
	data   []byte
	exists bool
	saves  int
}

func (s *memoryStore) Load(context.Context) ([]byte, bool, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return append([]byte(nil), s.data...), s.exists, nil
}

func (s *memoryStore) Save(_ context.Context, data []byte) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.data = append([]byte(nil), data...)
	s.exists = true
	s.saves++
	return nil
}

func (s *memoryStore) document(t *testing.T) *Document {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	doc, err := ParseDocument(s.data)
	require.NoError(t, err)
	return doc
}

// write sets the document as another process would.
func (s *memoryStore) write(t *testing.T, fn func(doc *Document)) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	doc, err := ParseDocument(s.data)
	require.NoError(t, err)
	fn(doc)
	data, err := doc.Encode()
	require.NoError(t, err)
	s.data = data
	s.exists = true
}

func freePort(t *testing.T) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	return port
}
