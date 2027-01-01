package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testServer struct {
	t      *testing.T
	store  *memoryStore
	server *Server
	logs   syncBuffer
}

func (ts *testServer) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(&ts.logs, format+"\n", args...)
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
	manager := NewManager(ts.store, ts.logf)
	_, _, err := manager.Load(context.Background())
	require.NoError(t, err)

	// start server
	ts.server, err = StartServer(cfg, manager, ts.logf)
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

	// a write is stored
	status, _ = ts.do("POST", "", []byte(testState))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, testState, string(ts.store.document(t).State))
	saves := ts.store.saves

	// an identical write is skipped
	status, _ = ts.do("POST", "", []byte(testState))
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, saves, ts.store.saves)

	// the state reads back byte for byte
	status, body := ts.do("GET", "", nil)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, testState, body)

	// no lock is served
	status, _ = ts.do("LOCK", "", []byte(`{"ID":"l1"}`))
	assert.Equal(t, http.StatusMethodNotAllowed, status)
}

func TestServerConflict(t *testing.T) {
	ts := newTestServer(t)

	// another machine writes the document
	ts.store.write(t, func(doc *Document) {
		doc.Header.Secrets["a"] = "b"
	})

	// a state write is refused rather than overwriting it
	status, _ := ts.do("POST", "", []byte(testState))
	assert.Equal(t, http.StatusConflict, status)
	assert.Nil(t, ts.store.document(t).State)
	assert.Equal(t, "b", ts.store.document(t).Header.Secrets["a"])
	assert.Contains(t, ts.logs.String(), "the document changed in 1Password")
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

func TestServerAbandoned(t *testing.T) {
	shortDelays(t, 200*time.Millisecond)
	ts := newTestServer(t)
	ts.store.mutex.Lock()
	ts.store.offline = -1
	ts.store.mutex.Unlock()

	// Terraform goes away while its write is repeated
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, "POST", ts.server.config.Address, strings.NewReader(testState))
	require.NoError(t, err)
	req.SetBasicAuth("optf", ts.server.token)
	req.Header.Set("Content-MD5", digest([]byte(testState)))
	time.AfterFunc(100*time.Millisecond, cancel)
	_, err = http.DefaultClient.Do(req)
	require.ErrorIs(t, err, context.Canceled)

	// the write is seen through, and the state kept when it fails
	ts.server.Close()
	assert.Contains(t, ts.logs.String(), "could not store the state: offline")
	assert.Equal(t, testState, string(ts.server.Abandoned()))
}
