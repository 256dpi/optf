package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var errOffline = &TransientError{Err: errors.New("offline")}

// memoryStore keeps a document in memory, in place of 1Password.
type memoryStore struct {
	mutex  sync.Mutex
	data   []byte
	writes int
	loads  int
	saves  int

	// offline fails this many calls, or all of them if negative, noSaves
	// fails every write, and lost stores this many writes but fails them all
	// the same.
	offline int
	noSaves bool
	lost    int
}

func (s *memoryStore) fail() error {
	if s.offline == 0 {
		return nil
	}
	s.offline--
	return errOffline
}

func (s *memoryStore) revision() string {
	if s.writes == 0 {
		return ""
	}
	return strconv.Itoa(s.writes)
}

func (s *memoryStore) Revision(context.Context) (string, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.revision(), s.fail()
}

func (s *memoryStore) Load(context.Context) ([]byte, string, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.loads++
	return append([]byte(nil), s.data...), s.revision(), s.fail()
}

func (s *memoryStore) Save(_ context.Context, data []byte) (string, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	s.saves++
	err := s.fail()
	if err != nil {
		return "", err
	} else if s.noSaves {
		return "", errOffline
	}
	s.data = append([]byte(nil), data...)
	s.writes++
	if s.lost > 0 {
		s.lost--
		return "", errOffline
	}
	return s.revision(), nil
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
	s.writes++
}

// shortDelays repeats failed calls without the usual pauses.
func shortDelays(t *testing.T, delays ...time.Duration) {
	before := retryDelays
	retryDelays = delays
	t.Cleanup(func() {
		retryDelays = before
	})
}

func freePort(t *testing.T) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	return port
}
