package main

import (
	"bytes"
	"fmt"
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

	// one header line, then the compressed state, byte for byte
	line, rest, ok := bytes.Cut(data, []byte("\n"))
	require.True(t, ok)
	assert.Contains(t, string(line), `{"optf":2,`)
	state, err := decompress(rest)
	require.NoError(t, err)
	assert.Equal(t, testState, string(state))

	parsed, err := ParseDocument(data)
	require.NoError(t, err)
	assert.Equal(t, testState, string(parsed.State))
	assert.Equal(t, doc.Header.Secrets, parsed.Header.Secrets)
	assert.Equal(t, doc.Header.State, parsed.Header.State)
}

func TestDocumentEmpty(t *testing.T) {
	doc, err := ParseDocument(nil)
	require.NoError(t, err)
	assert.Nil(t, doc.Header.State)
	assert.Empty(t, doc.Header.Secrets)

	data, err := doc.Encode()
	require.NoError(t, err)
	assert.Equal(t, `{"optf":2,"secrets":{},"state":null}`+"\n", string(data))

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
	assert.ErrorContains(t, err, "damaged document: the state does not decompress")

	// changed
	changed := bytes.Clone(data)
	changed[len(changed)-20] ^= 1
	_, err = ParseDocument(changed)
	assert.ErrorContains(t, err, "damaged document: the state does not decompress")

	// another state than the header records
	changed = bytes.Replace(data, []byte(doc.Header.State.MD5), []byte(digest(nil)), 1)
	_, err = ParseDocument(changed)
	assert.ErrorContains(t, err, "does not match the MD5")
	changed = bytes.Replace(data, []byte(`"size":`), []byte(`"size":1`), 1)
	_, err = ParseDocument(changed)
	assert.ErrorContains(t, err, "damaged document: the state has")

	// state without header record
	_, err = ParseDocument([]byte(`{"optf":1,"secrets":{},"state":null}` + "\n{}"))
	assert.ErrorContains(t, err, "records none")

	// unknown format
	_, err = ParseDocument([]byte(`{"optf":3}`))
	assert.ErrorContains(t, err, "unknown document format 3, this optf reads up to 2")

	// not JSON
	_, err = ParseDocument([]byte("hello\n"))
	assert.ErrorContains(t, err, "the header is not JSON")
}

func TestDocumentOldLock(t *testing.T) {
	// documents from before the lock moved to the machine still read
	doc, err := ParseDocument([]byte(`{"optf":1,"lock":{"ID":"l1"},"secrets":{"a":"b"},"state":null}` + "\n"))
	require.NoError(t, err)
	assert.Equal(t, "b", doc.Header.Secrets["a"])

	data, err := doc.Encode()
	require.NoError(t, err)
	assert.Equal(t, `{"optf":2,"secrets":{"a":"b"},"state":null}`+"\n", string(data))
}

func TestDocumentPlain(t *testing.T) {
	// a document from before the compression still reads
	line := fmt.Sprintf(`{"optf":1,"secrets":{"a":"b"},"state":{"size":%d,"md5":%q,"serial":7,"lineage":"abc-123"}}`, len(testState), digest([]byte(testState)))
	doc, err := ParseDocument([]byte(line + "\n" + testState))
	require.NoError(t, err)
	assert.Equal(t, testState, string(doc.State))
	assert.Equal(t, "b", doc.Header.Secrets["a"])

	// and is compressed when it is next written
	data, err := doc.Encode()
	require.NoError(t, err)
	assert.Contains(t, string(data), `{"optf":2,`)
	parsed, err := ParseDocument(data)
	require.NoError(t, err)
	assert.Equal(t, doc, parsed)

	// its state is checked too
	_, err = ParseDocument([]byte(line + "\n" + testState[1:]))
	assert.ErrorContains(t, err, "damaged document: the state has")
}
