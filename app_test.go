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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSecret = "sk_live_0123456789"

type testApp struct {
	t      *testing.T
	dir    string
	locks  string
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

	return &testApp{t: t, dir: dir, locks: t.TempDir(), store: &memoryStore{}}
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
		LockDir: ta.locks,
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

	// apply, storing the state and masking the leaked output, and reading
	// the document once
	saves, loads := ta.store.saves, ta.store.loads
	code, err = ta.run("", "apply", "-input=false", "-auto-approve")
	require.NoError(t, err)
	require.Equal(t, 0, code, ta.stdout.String()+ta.stderr.String())
	assert.Contains(t, ta.stdout.String(), "Apply complete! Resources: 1 added")
	assert.Contains(t, ta.stdout.String(), `leak = "`+concealed+`"`)
	assert.NotContains(t, ta.stdout.String()+ta.stderr.String(), testSecret)
	assert.Greater(t, ta.store.saves, saves)
	assert.Equal(t, loads+1, ta.store.loads)
	doc := ta.store.document(t)
	require.NotNil(t, doc.Header.State)
	assert.Equal(t, uint64(1), doc.Header.State.Serial)
	assert.Contains(t, string(doc.State), `"type": "terraform_data"`)

	// the state reads back through Terraform
	code, err = ta.run("", "state", "list")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, "terraform_data.x\n", ta.stdout.String())

	// a second plan shows no changes and writes nothing
	saves = ta.store.saves
	code, err = ta.run("", "plan", "-input=false", "-detailed-exitcode")
	require.NoError(t, err)
	assert.Equal(t, 0, code, ta.stdout.String()+ta.stderr.String())
	assert.Equal(t, saves, ta.store.saves)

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

func TestAppOffline(t *testing.T) {
	ta := newTestApp(t, true)
	shortDelays(t, time.Millisecond, time.Millisecond)

	// a run sees short failures through
	ta.store.offline = 2
	code, err := ta.run("", "init", "-input=false")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Contains(t, ta.stderr.String(), "reading the document failed, trying again in 1ms: offline")
	assert.Contains(t, ta.stderr.String(), "reading the document worked on attempt 3")
	code, err = ta.run(testSecret, "sec", "set", "secret")
	require.NoError(t, err)
	require.Equal(t, 0, code)

	// it gives up in the end, before running Terraform
	ta.store.offline = -1
	code, err = ta.run("", "apply", "-input=false", "-auto-approve")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "offline")
	assert.Empty(t, ta.stdout.String())

	// a state that cannot be stored ends in errored.tfstate, and Terraform
	// does not repeat what optf has
	ta.store.offline = 0
	ta.store.noSaves = true
	saves := ta.store.saves
	code, err = ta.run("", "apply", "-input=false", "-auto-approve")
	require.NoError(t, err)
	assert.Equal(t, 1, code)
	assert.Equal(t, saves+3, ta.store.saves)
	assert.Contains(t, ta.stderr.String(), "the state could not be stored and was saved to errored.tfstate")
	assert.FileExists(t, filepath.Join(ta.dir, "errored.tfstate"))

	// back online, it can be stored
	ta.store.noSaves = false
	code, err = ta.run("", "state", "push", filepath.Join(ta.dir, "errored.tfstate"))
	require.NoError(t, err)
	assert.Equal(t, 0, code, ta.stderr.String())
	assert.Contains(t, string(ta.store.document(t).State), `"type": "terraform_data"`)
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

	// another optf on this machine holds the document's lock
	lock, err := AcquireLock(ta.locks, &Config{Vault: "Test", Item: "test"}, "apply")
	require.NoError(t, err)

	// a secret cannot be set meanwhile, nor can a run start
	code, err = ta.run(testSecret, "sec", "set", "secret")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "another optf is using the document Test/test: optf apply, process")
	code, err = ta.run("", "plan", "-input=false")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "another optf is using the document Test/test")

	// listing the secrets needs no lock
	code, err = ta.run("", "sec", "ls")
	require.NoError(t, err)
	assert.Equal(t, 0, code)

	// once released, both work
	lock.Release()
	code, err = ta.run(testSecret, "sec", "set", "secret")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	code, err = ta.run("", "plan", "-input=false")
	require.NoError(t, err)
	assert.Equal(t, 0, code)
}

func TestAppSetJSON(t *testing.T) {
	ta := newTestApp(t, true)

	code, err := ta.run("", "init", "-input=false")
	require.NoError(t, err)
	require.Equal(t, 0, code)

	// bad input fails before 1Password is opened, without echoing a value
	for input, message := range map[string]string{
		`{"secret": "` + testSecret:          "stdin is not valid JSON, at byte",
		`{"secret": 42}`:                     "the value of secret is not a string",
		`["` + testSecret + `"]`:             "stdin is not a JSON object of names and string values",
		`{}`:                                 "stdin holds no secrets; nothing set",
		`null`:                               "stdin holds no secrets; nothing set",
		`{"bad name": "` + testSecret + `"}`: `"bad name" is not a variable name`,
		`{"secret": "` + testSecret + `", "x": ""}`: "the value of x is empty; nothing set",
	} {
		saves := ta.store.saves
		code, err = ta.run(input, "sec", "set", "-json")
		assert.Equal(t, 1, code, input)
		assert.ErrorContains(t, err, message, input)
		assert.NotContains(t, err.Error(), testSecret)
		assert.Equal(t, saves, ta.store.saves, input)
	}

	// a terminal or no input is refused
	code, err = ta.run("", "sec", "set", "-json")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "which needs a pipe")

	// a batch is set in one write, a value with newlines included
	saves := ta.store.saves
	code, err = ta.run(`{"secret": "`+testSecret+`", "other": "line 1\nline 2\n"}`, "sec", "set", "-json")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, saves+1, ta.store.saves)
	assert.Equal(t, map[string]string{
		"secret": testSecret,
		"other":  "line 1\nline 2\n",
	}, ta.store.document(t).Header.Secrets)
	assert.Contains(t, ta.stderr.String(), "set 2 secrets: other, secret")
	assert.Contains(t, ta.stderr.String(), "no variable other is declared")
	assert.NotContains(t, ta.stdout.String()+ta.stderr.String(), testSecret)

	// the same batch writes nothing, with either spelling of the flag
	saves = ta.store.saves
	code, err = ta.run(`{"secret": "`+testSecret+`", "other": "line 1\nline 2\n"}`, "sec", "set", "--json")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, saves, ta.store.saves)
	assert.Contains(t, ta.stderr.String(), "all 2 secrets already hold their values; nothing set")

	// a partly changed batch writes only the change
	code, err = ta.run(`{"secret": "`+testSecret+`", "other": "new"}`, "sec", "set", "-json")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, saves+1, ta.store.saves)
	assert.Equal(t, "new", ta.store.document(t).Header.Secrets["other"])
	assert.Contains(t, ta.stderr.String(), "set 1 secrets: other")
	assert.Contains(t, ta.stderr.String(), "1 already held their values")

	// the batch reaches Terraform
	code, err = ta.run("", "apply", "-input=false", "-auto-approve")
	require.NoError(t, err)
	require.Equal(t, 0, code, ta.stdout.String()+ta.stderr.String())
	assert.Contains(t, ta.stdout.String(), `leak = "`+concealed+`"`)
}

func TestAppDeleteMany(t *testing.T) {
	ta := newTestApp(t, true)

	code, err := ta.run("", "init", "-input=false")
	require.NoError(t, err)
	require.Equal(t, 0, code)

	code, err = ta.run(`{"secret": "`+testSecret+`", "a": "value a", "b": "value b", "c": "value c"}`, "sec", "set", "-json")
	require.NoError(t, err)
	require.Equal(t, 0, code)

	// bad and repeated names fail before 1Password is opened
	for args, message := range map[string]string{
		"a bad-name!": `"bad-name!" is not a variable name`,
		"a b a":       "a is named twice",
	} {
		saves := ta.store.saves
		code, err = ta.run("", append([]string{"sec", "del"}, strings.Fields(args)...)...)
		assert.Equal(t, 2, code, args)
		assert.ErrorContains(t, err, message, args)
		assert.Equal(t, saves, ta.store.saves, args)
	}

	// no name is a usage error
	code, err = ta.run("", "sec", "del")
	assert.Equal(t, 2, code)
	assert.ErrorContains(t, err, "optf sec del <name>...")

	// a missing name deletes nothing, and the error names every missing one
	saves := ta.store.saves
	code, err = ta.run("", "sec", "del", "a", "x", "b", "y")
	assert.Equal(t, 1, code)
	assert.ErrorContains(t, err, "no secret x, y; nothing deleted")
	assert.Equal(t, saves, ta.store.saves)
	assert.Len(t, ta.store.document(t).Header.Secrets, 4)

	// several names are deleted in one write
	code, err = ta.run("", "sec", "del", "a", "b")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Equal(t, saves+1, ta.store.saves)
	assert.Equal(t, map[string]string{
		"secret": testSecret,
		"c":      "value c",
	}, ta.store.document(t).Header.Secrets)
	assert.Contains(t, ta.stderr.String(), "deleted a, b")
	assert.NotContains(t, ta.stderr.String(), "still declared")

	// deleting a declared variable's secret says Terraform will ask for it
	code, err = ta.run("", "sec", "del", "secret", "c")
	require.NoError(t, err)
	require.Equal(t, 0, code)
	assert.Empty(t, ta.store.document(t).Header.Secrets)
	assert.Contains(t, ta.stderr.String(), "deleted secret, c")
	assert.Contains(t, ta.stderr.String(), "note: secret is still declared without a default")
	assert.NotContains(t, ta.stdout.String()+ta.stderr.String(), testSecret)
}

func TestEnvironment(t *testing.T) {
	env := environment([]string{
		"PATH=/bin",
		"TF_HTTP_PASSWORD=old",
		"TF_VAR_a=old",
		"TF_VAR_b=kept",
		"OP_SERVICE_ACCOUNT_TOKEN=ops_token",
		"OP_ACCOUNT=me",
	}, []string{"TF_HTTP_PASSWORD=new"}, map[string]string{"a": "1"})
	assert.Equal(t, []string{
		"PATH=/bin",
		"TF_VAR_b=kept",
		"OP_ACCOUNT=me",
		"TF_HTTP_PASSWORD=new",
		"TF_VAR_a=1",
	}, env)
}
