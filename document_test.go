package main

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testState = `{
  "version": 4,
  "terraform_version": "1.5.7",
  "serial": 7,
  "lineage": "abc-123",
  "outputs": {"url": {"value": "<a href=\"x\">&</a>", "type": "string"}},
  "resources": []
}
`

func TestDocumentRoundTrip(t *testing.T) {
	doc := NewDocument()
	doc.Header.Secrets["key"] = "line one\nline <two> & \"three\""
	require.NoError(t, doc.SetState([]byte(testState)))
	assert.Equal(t, uint64(7), doc.Header.State.Serial)
	assert.Equal(t, "abc-123", doc.Header.State.Lineage)
	assert.Equal(t, len(testState), doc.Header.State.Size)

	data, err := doc.Encode()
	require.NoError(t, err)

	// one header line, then the state byte for byte
	line, rest, ok := bytes.Cut(data, []byte("\n"))
	require.True(t, ok)
	assert.NotContains(t, string(line), "\n")
	assert.Equal(t, testState, string(rest))

	parsed, err := ParseDocument(data)
	require.NoError(t, err)
	assert.Equal(t, testState, string(parsed.State))
	assert.Equal(t, doc.Header.Secrets, parsed.Header.Secrets)
	assert.Equal(t, doc.Header.State, parsed.Header.State)
	assert.False(t, parsed.Locked())
}

func TestDocumentEmpty(t *testing.T) {
	doc, err := ParseDocument(nil)
	require.NoError(t, err)
	assert.Nil(t, doc.Header.State)
	assert.Empty(t, doc.Header.Secrets)

	data, err := doc.Encode()
	require.NoError(t, err)
	assert.Equal(t, `{"optf":1,"lock":null,"secrets":{},"state":null}`+"\n", string(data))

	doc, err = ParseDocument(data)
	require.NoError(t, err)
	assert.Nil(t, doc.Header.State)
	assert.Nil(t, doc.State)
}

func TestDocumentDamaged(t *testing.T) {
	doc := NewDocument()
	require.NoError(t, doc.SetState([]byte(testState)))
	data, err := doc.Encode()
	require.NoError(t, err)

	// truncated
	_, err = ParseDocument(data[:len(data)-3])
	assert.ErrorContains(t, err, "damaged document: the state has")

	// changed
	changed := bytes.Replace(data, []byte(`"serial": 7`), []byte(`"serial": 8`), 1)
	_, err = ParseDocument(changed)
	assert.ErrorContains(t, err, "does not match the MD5")

	// state without header record
	_, err = ParseDocument([]byte(`{"optf":1,"lock":null,"secrets":{},"state":null}` + "\n{}"))
	assert.ErrorContains(t, err, "records none")

	// unknown format
	_, err = ParseDocument([]byte(`{"optf":2}`))
	assert.ErrorContains(t, err, "unknown document format 2")

	// not JSON
	_, err = ParseDocument([]byte("hello\n"))
	assert.ErrorContains(t, err, "the header is not JSON")
}

func TestDocumentLock(t *testing.T) {
	doc := NewDocument()
	doc.Header.Lock = []byte(`{"ID":"l1","Operation":"OperationTypeApply","Who":"me@host","Created":"2026-12-09T00:00:00Z"}`)
	assert.True(t, doc.Locked())
	assert.Equal(t, "l1", doc.LockID())
	assert.Equal(t, "ID l1, OperationTypeApply by me@host since 2026-12-09T00:00:00Z", doc.LockSummary())

	data, err := doc.Encode()
	require.NoError(t, err)
	parsed, err := ParseDocument(data)
	require.NoError(t, err)
	assert.Equal(t, "l1", parsed.LockID())

	parsed.Header.Lock = nil
	data, err = parsed.Encode()
	require.NoError(t, err)
	parsed, err = ParseDocument(data)
	require.NoError(t, err)
	assert.False(t, parsed.Locked())
}
