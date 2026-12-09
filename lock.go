package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Lock is held by a run or a secret write while it uses a document, so that
// only one optf on this machine uses it at a time. It is an advisory lock the
// operating system holds on a file and releases when optf exits, however it
// exits, so a lock is never left behind. A run on another machine is not
// held off by it: the check before a state write catches that one.
type Lock struct {
	file *os.File
}

// defaultLockDir returns the directory of the lock files.
func defaultLockDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "optf", "locks")
}

// AcquireLock takes the lock of the configuration's document, or fails at once
// if another optf holds it, naming what that one is doing.
func AcquireLock(dir string, cfg *Config, what string) (*Lock, error) {
	// prepare directory
	err := os.MkdirAll(dir, 0700)
	if err != nil {
		return nil, err
	}

	// open the file named after the document
	sum := sha256.Sum256([]byte(cfg.Vault + "/" + cfg.Item))
	file, err := os.OpenFile(filepath.Join(dir, hex.EncodeToString(sum[:8])+".lock"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}

	// take the lock
	err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		holder, _ := io.ReadAll(file)
		_ = file.Close()
		return nil, fmt.Errorf("another optf is using the document %s: %s", cfg.Name(), strings.TrimSpace(string(holder)))
	} else if err != nil {
		_ = file.Close()
		return nil, err
	}

	// say who holds it
	_ = file.Truncate(0)
	_, _ = file.WriteAt([]byte(fmt.Sprintf("optf %s, process %d, since %s\n", what, os.Getpid(), time.Now().Format(time.RFC3339))), 0)

	return &Lock{file: file}, nil
}

// Release releases the lock.
func (l *Lock) Release() {
	_ = l.file.Truncate(0)
	_ = syscall.Flock(int(l.file.Fd()), syscall.LOCK_UN)
	_ = l.file.Close()
}
