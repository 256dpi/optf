package main

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type syncBuffer struct {
	mutex sync.Mutex
	buf   bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buf.String()
}

func TestMasker(t *testing.T) {
	var out syncBuffer
	m := NewMasker(&out, []string{"sk_live_123", "sk_live_123456", "abc", "pem\nkey"})

	_, err := m.Write([]byte("a sk_live_123 b sk_live_123456 c sk_live_12 abc pem\nkey pem\r\nkey"))
	require.NoError(t, err)
	require.NoError(t, m.Flush())
	assert.Equal(t, "a "+concealed+" b "+concealed+" c sk_live_12 abc "+concealed+" "+concealed, out.String())
}

func TestMaskerSplit(t *testing.T) {
	var out syncBuffer
	m := NewMasker(&out, []string{"sk_live_123"})

	// a value split across writes is still caught
	_, err := m.Write([]byte("key: sk_li"))
	require.NoError(t, err)
	assert.Equal(t, "key: ", out.String())
	_, err = m.Write([]byte("ve_123 done"))
	require.NoError(t, err)
	assert.Equal(t, "key: "+concealed+" done", out.String())
}

func TestMaskerIdleFlush(t *testing.T) {
	var out syncBuffer
	m := NewMasker(&out, []string{"secret-value"})

	// a tail that only looks like the start of a value is written once the
	// output is idle, so a prompt is never held back
	_, err := m.Write([]byte("Enter a value: se"))
	require.NoError(t, err)
	assert.Equal(t, "Enter a value: ", out.String())
	time.Sleep(3 * idleFlush)
	assert.Equal(t, "Enter a value: se", out.String())
}
