package main

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// format is the version of the document format optf writes and reads.
const format = 1

// Header is the first line of a document: optf's own data, as one line of
// compact JSON.
type Header struct {
	// Optf is the version of the document format.
	Optf int `json:"optf"`

	// Lock is Terraform's lock info while a run holds the lock, and null
	// otherwise. It is kept as Terraform sent it, as a held lock is answered
	// with it.
	Lock json.RawMessage `json:"lock"`

	// Secrets maps a variable name to its value.
	Secrets map[string]string `json:"secrets"`

	// State describes the state that follows the header, and is null while
	// the document holds none.
	State *StateInfo `json:"state"`
}

// StateInfo describes the state that follows the header.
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
// then, after its newline, the state exactly as Terraform posted it. The
// state is never decoded and encoded again, so it stays byte for byte what
// Terraform wrote.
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
	if header.Optf != format {
		return nil, fmt.Errorf("unknown document format %d, optf reads %d", header.Optf, format)
	}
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

// Encode returns the document's bytes: the header, a newline and the state.
func (d *Document) Encode() ([]byte, error) {
	// encode header, compact and so on one line
	line, err := json.Marshal(d.Header)
	if err != nil {
		return nil, err
	}

	// join header and state
	buf := make([]byte, 0, len(line)+1+len(d.State))
	buf = append(buf, line...)
	buf = append(buf, '\n')
	buf = append(buf, d.State...)

	return buf, nil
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

// Locked returns whether a run holds the lock.
func (d *Document) Locked() bool {
	return len(d.Header.Lock) > 0 && string(d.Header.Lock) != "null"
}

// LockID returns the ID of the held lock, or an empty string.
func (d *Document) LockID() string {
	if !d.Locked() {
		return ""
	}
	var info struct {
		ID string `json:"ID"`
	}
	_ = json.Unmarshal(d.Header.Lock, &info)
	return info.ID
}

// LockSummary describes the held lock for a message.
func (d *Document) LockSummary() string {
	var info struct {
		ID        string `json:"ID"`
		Operation string `json:"Operation"`
		Who       string `json:"Who"`
		Created   string `json:"Created"`
	}
	_ = json.Unmarshal(d.Header.Lock, &info)
	return fmt.Sprintf("ID %s, %s by %s since %s", info.ID, info.Operation, info.Who, info.Created)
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
