package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSecret = "sk_live_0123456789"

type testApp struct {
	t      *testing.T
	dir    string
	store  *memoryStore
	stdout bytes.Buffer
	stderr bytes.Buffer
}

func newTestApp(t *testing.T, sensitive bool) *testApp {
	// skip without terraform
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform is not installed")
	}

	// write configuration
	dir := writeFiles(t, map[string]string{
		"main.tf": fmt.Sprintf(`
terraform {
  backend "http" {
    address = "http://127.0.0.1:%d/Test/test?account=test&engine=terraform"
  }
}

variable "secret" {
  type      = string
  sensitive = %t
}

resource "terraform_data" "x" {
  input = var.secret
}

output "leak" {
  value = nonsensitive(var.secret)
}
`, freePort(t), sensitive),
	})

	return &testApp{t: t, dir: dir, store: &memoryStore{}}
}

func (ta *testApp) run(stdin string, args ...string) (int, error) {
	// reset outputs
	ta.stdout.Reset()
	ta.stderr.Reset()

	// prepare app
	app := &App{
		Stdout: &ta.stdout,
		Stderr: &ta.stderr,
		Open: func(context.Context, *Config) (Store, error) {
			return ta.store, nil
		},
	}

	// prepare input
	if stdin != "" {
		file := filepath.Join(ta.t.TempDir(), "stdin")
		require.NoError(ta.t, os.WriteFile(file, []byte(stdin), 0600))
		f, err := os.Open(file)
		require.NoError(ta.t, err)
		defer f.Close()
		app.Stdin = f
	}

	return app.Main(append([]string{"-chdir=" + ta.dir}, args...))
}

func TestApp(t *testing.T) {
	ta := newTestApp(t, true)

	// a missing document is not created by other commands
	code, err := ta.run("", "plan", "-input=false")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "the document Test/test does not exist in 1Password; optf init creates it")

	// init creates it
	code, err = ta.run("", "init", "-input=false")
	require.NoError(t, err, ta.stderr.String())
	require.Equal(t, 0, code, ta.stdout.String()+ta.stderr.String())
	assert.Contains(t, ta.stderr.String(), "created the document Test/test")
	assert.Nil(t, ta.store.document(t).Header.State)

	// set the secret from stdin
	code, err = ta.run(testSecret+"\n", "sec", "set", "secret")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, testSecret, ta.store.document(t).Header.Secrets["secret"])
	assert.NotContains(t, ta.stdout.String()+ta.stderr.String(), testSecret)

	// list it without its value
	code, err = ta.run("", "sec", "ls")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, "NAME    STATUS\nsecret  set\n", ta.stdout.String())

	// apply, locking, storing the state and masking the leaked output
	saves := ta.store.saves
	code, err = ta.run("", "apply", "-input=false", "-auto-approve")
	require.NoError(t, err)
	require.Equal(t, 0, code, ta.stdout.String()+ta.stderr.String())
	assert.Contains(t, ta.stdout.String(), "Apply complete! Resources: 1 added")
	assert.Contains(t, ta.stdout.String(), `leak = "`+concealed+`"`)
	assert.NotContains(t, ta.stdout.String()+ta.stderr.String(), testSecret)
	assert.GreaterOrEqual(t, ta.store.saves-saves, 3, "lock, state and unlock")
	doc := ta.store.document(t)
	assert.False(t, doc.Locked())
	require.NotNil(t, doc.Header.State)
	assert.Equal(t, uint64(1), doc.Header.State.Serial)
	assert.Contains(t, string(doc.State), `"type": "terraform_data"`)

	// the state reads back through Terraform
	code, err = ta.run("", "state", "list")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, "terraform_data.x\n", ta.stdout.String())

	// a second plan shows no changes
	code, err = ta.run("", "plan", "-input=false", "-detailed-exitcode")
	require.NoError(t, err)
	assert.Equal(t, 0, code, ta.stdout.String()+ta.stderr.String())

	// saved plans are refused
	code, err = ta.run("", "plan", "-out=plan")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "refusing plan -out")

	// the token is not kept in the working directory
	data, err := os.ReadFile(filepath.Join(ta.dir, ".terraform", "terraform.tfstate"))
	require.NoError(t, err)
	assert.NotContains(t, string(data), "TF_HTTP_PASSWORD")
	assert.NotContains(t, strings.ToLower(string(data)), `"password": "`)
	assert.NoFileExists(t, filepath.Join(ta.dir, "terraform.tfstate"))

	// delete the secret
	code, err = ta.run("", "sec", "del", "secret")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Empty(t, ta.store.document(t).Header.Secrets)
}

func TestAppRefusesInsensitive(t *testing.T) {
	ta := newTestApp(t, false)

	code, err := ta.run("", "init", "-input=false")
	require.NoError(t, err)
	require.Equal(t, 0, code)

	code, err = ta.run(testSecret, "sec", "set", "secret")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Contains(t, ta.stderr.String(), "secret is not declared sensitive = true")

	code, err = ta.run("", "plan", "-input=false")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "not declared sensitive = true: secret")
}

func TestAppLocked(t *testing.T) {
	ta := newTestApp(t, true)

	code, err := ta.run("", "init", "-input=false")
	require.NoError(t, err)
	require.Equal(t, 0, code)

	// another run holds the lock
	ta.store.write(t, func(doc *Document) {
		doc.Header.Lock = []byte(`{"ID":"other","Operation":"OperationTypeApply","Info":"","Who":"someone@elsewhere","Version":"1.5.7","Created":"2026-12-09T00:00:00Z","Path":""}`)
	})

	// a secret cannot be set meanwhile
	code, err = ta.run(testSecret, "sec", "set", "secret")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "a run holds the lock (ID other")

	// nor can Terraform take the lock
	code, err = ta.run("", "apply", "-input=false", "-auto-approve", "-lock-timeout=0s", "-var=secret=x")
	require.NoError(t, err)
	assert.Equal(t, 1, code)
	assert.Contains(t, ta.stderr.String(), "HTTP remote state already locked: ID=other")

	// force-unlock clears it
	code, err = ta.run("", "force-unlock", "-force", "other")
	require.NoError(t, err)
	assert.Equal(t, 0, code, ta.stdout.String()+ta.stderr.String())
	assert.False(t, ta.store.document(t).Locked())
}
