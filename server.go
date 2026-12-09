package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// errLocked reports that another run holds the lock a run asks for.
var errLocked = errors.New("locked")

// errHeld reports a write refused because another run holds the lock.
var errHeld = errors.New("refused while another run holds the lock")

// Server serves a document's state to Terraform's http backend, on the port
// the backend address names, on 127.0.0.1 only.
type Server struct {
	config   *Config
	manager  *Manager
	token    string
	logf     func(format string, args ...any)
	listener net.Listener
	server   *http.Server
}

// StartServer starts serving the state. Every request must carry a token as
// basic auth, made for this run, so no other local process can read the state
// off the port.
func StartServer(cfg *Config, manager *Manager, logf func(format string, args ...any)) (*Server, error) {
	// make token
	buf := make([]byte, 32)
	_, err := rand.Read(buf)
	if err != nil {
		return nil, err
	}

	// listen
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", cfg.Port))
	if err != nil {
		return nil, fmt.Errorf("cannot serve the state on 127.0.0.1:%d, which the backend address names (is another optf running?): %w", cfg.Port, err)
	}

	// prepare server
	s := &Server{
		config:   cfg,
		manager:  manager,
		token:    hex.EncodeToString(buf),
		logf:     logf,
		listener: listener,
	}
	s.server = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}

	// serve
	go func() {
		_ = s.server.Serve(listener)
	}()

	return s, nil
}

// Env returns the environment that points Terraform's http backend at the
// lock and the token. The state address comes from the configuration.
func (s *Server) Env() []string {
	return []string{
		"TF_HTTP_LOCK_ADDRESS=" + s.config.Address + "/lock",
		"TF_HTTP_UNLOCK_ADDRESS=" + s.config.Address + "/lock",
		"TF_HTTP_USERNAME=optf",
		"TF_HTTP_PASSWORD=" + s.token,
	}
}

// Close stops serving.
func (s *Server) Close() {
	_ = s.server.Close()
}

// ServeHTTP implements the http.Handler interface.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// check token
	user, pass, ok := r.BasicAuth()
	if !ok || user != "optf" || subtle.ConstantTimeCompare([]byte(pass), []byte(s.token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// route request
	path := strings.TrimSuffix(r.URL.EscapedPath(), "/")
	switch {
	case path == s.config.Path && r.Method == "GET":
		s.get(w)
	case path == s.config.Path && r.Method == "POST":
		s.post(w, r)
	case path == s.config.Path+"/lock" && r.Method == "LOCK":
		s.lock(w, r)
	case path == s.config.Path+"/lock" && r.Method == "UNLOCK":
		s.unlock(w, r)
	case path == s.config.Path || path == s.config.Path+"/lock":
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (s *Server) get(w http.ResponseWriter) {
	// get document
	doc := s.manager.Document()

	// handle missing state
	if doc.Header.State == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// write state
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-MD5", doc.Header.State.MD5)
	_, _ = w.Write(doc.State)
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	// read state
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// check digest
	sum := digest(body)
	if r.Header.Get("Content-MD5") != sum {
		s.logf("refused to store the state: it does not match its Content-MD5")
		http.Error(w, "the state does not match its Content-MD5", http.StatusBadRequest)
		return
	}

	// store state, unless identical, checking for another write first
	id := r.URL.Query().Get("ID")
	err = s.manager.Update(r.Context(), true, func(doc *Document) (bool, error) {
		if doc.Locked() && doc.LockID() != id {
			return false, fmt.Errorf("%w (%s)", errHeld, doc.LockSummary())
		}
		if doc.Header.State != nil && doc.Header.State.MD5 == sum {
			return false, nil
		}
		return true, doc.SetState(body)
	})
	if err != nil {
		s.fail(w, "store the state", err)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (s *Server) lock(w http.ResponseWriter, r *http.Request) {
	// read lock info
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	id, err := lockID(body)
	if err != nil || id == "" {
		http.Error(w, "invalid lock info", http.StatusBadRequest)
		return
	}

	// take lock; Terraform locks before it reads, so the lock starts from the
	// document as it is now rather than checking for another write
	var held json.RawMessage
	err = s.manager.Update(r.Context(), false, func(doc *Document) (bool, error) {
		if doc.Locked() {
			if doc.LockID() == id {
				return false, nil
			}
			held = doc.Header.Lock
			return false, errLocked
		}
		var compact bytes.Buffer
		err := json.Compact(&compact, body)
		if err != nil {
			return false, err
		}
		doc.Header.Lock = compact.Bytes()
		return true, nil
	})
	if errors.Is(err, errLocked) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusLocked)
		_, _ = w.Write(held)
		return
	} else if err != nil {
		s.fail(w, "take the lock", err)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (s *Server) unlock(w http.ResponseWriter, r *http.Request) {
	// read lock info, which force-unlock sends empty
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var id string
	if len(bytes.TrimSpace(body)) > 0 {
		id, err = lockID(body)
		if err != nil || id == "" {
			http.Error(w, "invalid lock info", http.StatusBadRequest)
			return
		}
	}

	// release lock; an unlock never clears another run's lock, except a
	// forced one
	err = s.manager.Update(r.Context(), false, func(doc *Document) (bool, error) {
		if !doc.Locked() {
			return false, nil
		}
		if id != "" && doc.LockID() != id {
			return false, fmt.Errorf("%w (%s)", errHeld, doc.LockSummary())
		}
		doc.Header.Lock = nil
		return true, nil
	})
	if err != nil {
		s.fail(w, "release the lock", err)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func (s *Server) fail(w http.ResponseWriter, action string, err error) {
	// log error, as Terraform shows only the status
	s.logf("could not %s: %s", action, err)

	// respond with a conflict, which Terraform does not retry, or an error,
	// which it does
	status := http.StatusInternalServerError
	if errors.Is(err, ErrConflict) || errors.Is(err, errHeld) {
		status = http.StatusConflict
	}
	http.Error(w, err.Error(), status)
}

func lockID(body []byte) (string, error) {
	var info struct {
		ID string `json:"ID"`
	}
	err := json.Unmarshal(body, &info)
	return info.ID, err
}
