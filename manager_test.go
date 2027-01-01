package main

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestManager(t *testing.T) (*Manager, *memoryStore) {
	// prepare store
	store := &memoryStore{}
	store.write(t, func(doc *Document) {
		doc.Header.Secrets["a"] = "1"
	})

	// load document
	manager := NewManager(store, t.Logf)
	_, exists, err := manager.Load(context.Background())
	require.NoError(t, err)
	require.True(t, exists)

	return manager, store
}

func setSecret(value string) func(doc *Document) (bool, error) {
	return func(doc *Document) (bool, error) {
		doc.Header.Secrets["a"] = value
		return true, nil
	}
}

func TestManagerReadsOnce(t *testing.T) {
	manager, store := newTestManager(t)

	// writes do not read the document again
	before := manager.Document()
	require.NoError(t, manager.Update(context.Background(), true, setSecret("2")))
	require.NoError(t, manager.Update(context.Background(), true, setSecret("3")))
	assert.Equal(t, "3", store.document(t).Header.Secrets["a"])
	assert.Equal(t, 1, store.loads)

	// a document handed out before stays as it was
	assert.Equal(t, "1", before.Header.Secrets["a"])

	// a new revision of the same document is read, but is no conflict
	store.write(t, func(*Document) {})
	require.NoError(t, manager.Update(context.Background(), true, setSecret("4")))
	assert.Equal(t, 2, store.loads)

	// another write is
	store.write(t, func(doc *Document) {
		doc.Header.Secrets["b"] = "1"
	})
	saves := store.saves
	assert.ErrorIs(t, manager.Update(context.Background(), true, setSecret("5")), ErrConflict)
	assert.Equal(t, saves, store.saves)
}

func TestManagerLostResponse(t *testing.T) {
	shortDelays(t, time.Millisecond)
	manager, store := newTestManager(t)

	// a write that arrived without its response is not repeated
	store.lost = 1
	require.NoError(t, manager.Update(context.Background(), true, setSecret("2")))
	assert.Equal(t, 1, store.saves)
	assert.Equal(t, "2", store.document(t).Header.Secrets["a"])

	// nor is it a conflict for the next write, had the run given up on it
	shortDelays(t)
	store.lost = 1
	assert.ErrorIs(t, manager.Update(context.Background(), true, setSecret("3")), errOffline)
	require.NoError(t, manager.Update(context.Background(), true, setSecret("4")))
	assert.Equal(t, "4", store.document(t).Header.Secrets["a"])
}

func TestManagerLostResponseConflict(t *testing.T) {
	shortDelays(t, 50*time.Millisecond)
	manager, store := newTestManager(t)

	// another write during the pause is not overwritten
	store.noSaves = true
	time.AfterFunc(20*time.Millisecond, func() {
		store.write(t, func(doc *Document) {
			doc.Header.Secrets["b"] = "1"
		})
	})
	assert.ErrorIs(t, manager.Update(context.Background(), true, setSecret("2")), ErrConflict)
	assert.Equal(t, 1, store.saves)
}
