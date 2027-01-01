package main

import (
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
)

// format is the version of the document format optf writes. It also reads
// plainFormat, the one before it, which holds the state uncompressed.
const (
	format      = 2
	plainFormat = 1
)

// Header is the first line of a document: optf's own data, as one line of
// compact JSON.
type Header struct {
	// Optf is the version of the document format.
	Optf int `json:"optf"`

	// Secrets maps a variable name to its value.
	Secrets map[string]string `json:"secrets"`

	// State describes the state that follows the header, and is null while
	// the document holds none.
	State *StateInfo `json:"state"`
}

// StateInfo describes the state that follows the header, as it is before its
// compression.
type StateInfo struct {
	// Size is the length of the state in bytes.
	Size int `json:"size"`

	// MD5 is the state's MD5 digest in base64, as Terraform sends it in the
	// Content-MD5 header of a write.
	MD5 string `json:"md5"`

	// Serial and Lineage are read from the state, for a reader of the header.
	Serial  uint64 `json:"serial"`
	Lineage string `json:"lineage"`
}

// Document is the content of a workspace's 1Password document: the header,
// then, after its newline, the state as Terraform posted it, compressed with
// gzip. The state's JSON is never decoded and encoded again, so it stays byte
// for byte what Terraform wrote.
type Document struct {
	Header Header
	State  []byte
}

// NewDocument returns an empty document.
func NewDocument() *Document {
	return &Document{
		Header: Header{
			Optf:    format,
			Secrets: map[string]string{},
		},
	}
}

// ParseDocument parses a document. Empty data is an empty document. The state
// is checked against the size and MD5 the header records, so a truncated or
// damaged document fails here rather than reaching Terraform.
func ParseDocument(data []byte) (*Document, error) {
	// handle empty data
	if len(data) == 0 {
		return NewDocument(), nil
	}

	// split off the header, as compact JSON holds no raw newline
	line, rest, _ := bytes.Cut(data, []byte("\n"))

	// decode header
	var header Header
	err := json.Unmarshal(line, &header)
	if err != nil {
		return nil, fmt.Errorf("damaged document: the header is not JSON: %w", err)
	}
	if header.Optf != format && header.Optf != plainFormat {
		return nil, fmt.Errorf("unknown document format %d, this optf reads up to %d: a newer optf wrote it", header.Optf, format)
	}
	compressed := header.Optf != plainFormat
	header.Optf = format
	if header.Secrets == nil {
		header.Secrets = map[string]string{}
	}

	// prepare document
	doc := &Document{Header: header}

	// check state
	if header.State == nil {
		if len(rest) > 0 {
			return nil, errors.New("damaged document: a state follows a header that records none")
		}
		return doc, nil
	}
	if compressed {
		rest, err = decompress(rest)
		if err != nil {
			return nil, fmt.Errorf("damaged document: the state does not decompress: %w", err)
		}
	}
	if len(rest) != header.State.Size {
		return nil, fmt.Errorf("damaged document: the state has %d bytes, the header records %d", len(rest), header.State.Size)
	}
	if digest(rest) != header.State.MD5 {
		return nil, errors.New("damaged document: the state does not match the MD5 the header records")
	}

	// set state
	doc.State = rest

	return doc, nil
}

// Clone returns a copy that can be changed without changing the document.
func (d *Document) Clone() *Document {
	clone := *d
	clone.Header.Secrets = maps.Clone(d.Header.Secrets)
	return &clone
}

// Encode returns the document's bytes: the header, a newline and the
// compressed state.
func (d *Document) Encode() ([]byte, error) {
	// encode header, compact and so on one line
	line, err := json.Marshal(d.Header)
	if err != nil {
		return nil, err
	}

	// write header
	var buf bytes.Buffer
	buf.Write(line)
	buf.WriteByte('\n')

	// write compressed state
	if d.Header.State != nil {
		w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if err != nil {
			return nil, err
		}
		_, err = w.Write(d.State)
		if err != nil {
			return nil, err
		}
		err = w.Close()
		if err != nil {
			return nil, err
		}
	}

	return buf.Bytes(), nil
}

// SetState sets the state as Terraform posted it, and records its size, MD5,
// serial and lineage in the header. Reading the serial and lineage decodes a
// copy; the state itself is kept as it is.
func (d *Document) SetState(data []byte) error {
	// read serial and lineage
	var meta struct {
		Serial  uint64 `json:"serial"`
		Lineage string `json:"lineage"`
	}
	err := json.Unmarshal(data, &meta)
	if err != nil {
		return fmt.Errorf("the state is not JSON: %w", err)
	}

	// set state
	d.State = bytes.Clone(data)
	d.Header.State = &StateInfo{
		Size:    len(data),
		MD5:     digest(data),
		Serial:  meta.Serial,
		Lineage: meta.Lineage,
	}

	return nil
}

// decompress returns what gzip compressed to data.
func decompress(data []byte) ([]byte, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// digest returns the MD5 digest of data in base64.
func digest(data []byte) string {
	sum := md5.Sum(data)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// headerOf returns the header line of a document's bytes, or nil for none.
func headerOf(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	line, _, _ := bytes.Cut(data, []byte("\n"))
	return line
}
