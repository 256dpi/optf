package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testServer struct {
	t      *testing.T
	store  *memoryStore
	server *Server
	logs   []string
}

func newTestServer(t *testing.T) *testServer {
	// prepare config
	port := freePort(t)
	cfg := &Config{}
	require.NoError(t, parseAddress(cfg, fmt.Sprintf("http://127.0.0.1:%d/Vault/item", port)))

	// prepare store
	ts := &testServer{t: t, store: &memoryStore{}}
	ts.store.write(t, func(*Document) {})

	// load document
	manager := NewManager(ts.store)
	_, _, err := manager.Load(context.Background())
	require.NoError(t, err)

	// start server
	ts.server, err = StartServer(cfg, manager, func(format string, args ...any) {
		ts.logs = append(ts.logs, fmt.Sprintf(format, args...))
	})
	require.NoError(t, err)
	t.Cleanup(ts.server.Close)

	return ts
}

func (ts *testServer) request(method, path string, body []byte, token string) (int, string) {
	// prepare request
	req, err := http.NewRequest(method, ts.server.config.Address+path, bytes.NewReader(body))
	require.NoError(ts.t, err)
	req.SetBasicAuth("optf", token)
	if body != nil {
		req.Header.Set("Content-MD5", digest(body))
	}

	// send request
	res, err := http.DefaultClient.Do(req)
	require.NoError(ts.t, err)
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	require.NoError(ts.t, err)

	return res.StatusCode, string(data)
}

func (ts *testServer) do(method, path string, body []byte) (int, string) {
	return ts.request(method, path, body, ts.server.token)
}

func TestServerFlow(t *testing.T) {
	ts := newTestServer(t)

	// no state yet
	status, _ := ts.do("GET", "", nil)
	assert.Equal(t, http.StatusNoContent, status)

	// lock
	lock := []byte(`{"ID":"l1","Operation":"OperationTypeApply","Who":"me@host","Version":"1.5.7","Created":"2026-12-09T00:00:00Z","Path":""}`)
	status, _ = ts.do("LOCK", "/lock", lock)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "l1", ts.store.document(t).LockID())

	// a second lock is refused with the holder's info
	status, body := ts.do("LOCK", "/lock", []byte(`{"ID":"l2"}`))
	assert.Equal(t, http.StatusLocked, status)
	assert.Contains(t, body, `"ID":"l1"`)

	// a write without the lock's ID is refused
	status, _ = ts.do("POST", "", []byte(testState))
	assert.Equal(t, http.StatusConflict, status)

	// a write with it is stored
	status, _ = ts.do("POST", "?ID=l1", []byte(testState))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, testState, string(ts.store.document(t).State))
	saves := ts.store.saves

	// an identical write is skipped
	status, _ = ts.do("POST", "?ID=l1", []byte(testState))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, saves, ts.store.saves)

	// the state reads back byte for byte
	status, body = ts.do("GET", "", nil)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, testState, body)

	// unlock with another ID is refused, with the right one it works
	status, _ = ts.do("UNLOCK", "/lock", []byte(`{"ID":"l2"}`))
	assert.Equal(t, http.StatusConflict, status)
	status, _ = ts.do("UNLOCK", "/lock", lock)
	assert.Equal(t, http.StatusOK, status)
	assert.False(t, ts.store.document(t).Locked())
}

func TestServerConflict(t *testing.T) {
	ts := newTestServer(t)

	// another process writes the document
	ts.store.write(t, func(doc *Document) {
		doc.Header.Secrets["a"] = "b"
	})

	// a state write is refused rather than overwriting it
	status, _ := ts.do("POST", "", []byte(testState))
	assert.Equal(t, http.StatusConflict, status)
	assert.Nil(t, ts.store.document(t).State)
	assert.Equal(t, "b", ts.store.document(t).Header.Secrets["a"])
	assert.Contains(t, strings.Join(ts.logs, "\n"), "the document changed in 1Password")

	// a lock starts from the document as it is, and a write after it works
	status, _ = ts.do("LOCK", "/lock", []byte(`{"ID":"l1"}`))
	assert.Equal(t, http.StatusOK, status)
	status, _ = ts.do("POST", "?ID=l1", []byte(testState))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "b", ts.store.document(t).Header.Secrets["a"])
	assert.Equal(t, testState, string(ts.store.document(t).State))
}

func TestServerForceUnlock(t *testing.T) {
	ts := newTestServer(t)

	status, _ := ts.do("LOCK", "/lock", []byte(`{"ID":"l1"}`))
	assert.Equal(t, http.StatusOK, status)

	// force-unlock sends no lock info
	status, _ = ts.do("UNLOCK", "/lock", []byte{})
	assert.Equal(t, http.StatusOK, status)
	assert.False(t, ts.store.document(t).Locked())
}

func TestServerChecks(t *testing.T) {
	ts := newTestServer(t)

	// the token is required
	status, _ := ts.request("GET", "", nil, "wrong")
	assert.Equal(t, http.StatusUnauthorized, status)

	// the body must match its digest
	req, err := http.NewRequest("POST", ts.server.config.Address, strings.NewReader(testState))
	require.NoError(t, err)
	req.SetBasicAuth("optf", ts.server.token)
	req.Header.Set("Content-MD5", digest([]byte("other")))
	res, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = res.Body.Close()
	assert.Equal(t, http.StatusBadRequest, res.StatusCode)

	// other paths and methods are refused
	status, _ = ts.do("GET", "/other", nil)
	assert.Equal(t, http.StatusNotFound, status)
	status, _ = ts.do("DELETE", "", nil)
	assert.Equal(t, http.StatusMethodNotAllowed, status)
}
