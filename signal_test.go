package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMain runs the test binary as optf, with a document in a file, when
// OPTF_TEST_STORE names one, so a test can run optf as a process of its own.
func TestMain(m *testing.M) {
	if path := os.Getenv("OPTF_TEST_STORE"); path != "" {
		app := &App{
			Stdin:  os.Stdin,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
			Open: func(context.Context, *Config) (Store, error) {
				return &fileStore{path: path}, nil
			},
			LockDir: filepath.Join(filepath.Dir(path), "locks"),
		}
		code, err := app.Main(os.Args[1:])
		if err != nil {
			app.logf("%s", err)
			if code == 0 {
				code = 1
			}
		}
		os.Exit(code)
	}

	os.Exit(m.Run())
}

// fileStore keeps a document in a file, in place of 1Password. It is offline
// while a second file with the suffix .offline exists.
type fileStore struct {
	path string
}

func (s *fileStore) Revision(ctx context.Context) (string, error) {
	_, revision, err := s.Load(ctx)
	return revision, err
}

func (s *fileStore) Load(context.Context) ([]byte, string, error) {
	if _, err := os.Stat(s.path + ".offline"); err == nil {
		return nil, "", errOffline
	}
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	} else if err != nil {
		return nil, "", err
	}
	return data, digest(data), nil
}

func (s *fileStore) Save(_ context.Context, data []byte) (string, error) {
	if _, err := os.Stat(s.path + ".offline"); err == nil {
		return "", errOffline
	}
	err := os.WriteFile(s.path+".tmp", data, 0600)
	if err != nil {
		return "", err
	}
	return digest(data), os.Rename(s.path+".tmp", s.path)
}

// slowConfig creates one resource at once and then takes a while on another.
const slowConfig = `
terraform {
  backend "http" {
    address = "http://127.0.0.1:%d/Test/test"
  }
}

variable "secret" {
  type      = string
  sensitive = true
}

resource "terraform_data" "a" {
  input = var.secret
}

resource "terraform_data" "b" {
  depends_on = [terraform_data.a]

  provisioner "local-exec" {
    command = "sleep 5"
  }
}

output "leak" {
  value = nonsensitive(var.secret)
}
`

type process struct {
	t     *testing.T
	dir   string
	store string
}

func newProcess(t *testing.T) *process {
	// skip without terraform
	if _, err := exec.LookPath("terraform"); err != nil {
		t.Skip("terraform is not installed")
	}

	// write configuration
	p := &process{t: t}
	p.dir = writeFiles(t, map[string]string{
		"main.tf": fmt.Sprintf(slowConfig, freePort(t)),
	})
	p.store = filepath.Join(t.TempDir(), "document")

	// init and set the secret
	p.run(nil, "init", "-input=false")
	p.run(strings.NewReader(testSecret), "sec", "set", "secret")

	return p
}

func (p *process) command(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], append([]string{"-chdir=" + p.dir}, args...)...)
	cmd.Env = append(os.Environ(), "OPTF_TEST_STORE="+p.store)
	return cmd
}

func (p *process) run(stdin io.Reader, args ...string) {
	cmd := p.command(args...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	require.NoError(p.t, err, string(out))
}

func (p *process) document() *Document {
	data, err := os.ReadFile(p.store)
	require.NoError(p.t, err)
	doc, err := ParseDocument(data)
	require.NoError(p.t, err)
	return doc
}

// unlocked checks that no optf holds the document's lock.
func (p *process) unlocked() {
	lock, err := AcquireLock(filepath.Join(filepath.Dir(p.store), "locks"), &Config{Vault: "Test", Item: "test"}, "test")
	require.NoError(p.t, err)
	lock.Release()
}

// waitFor waits until the output contains text.
func waitFor(t *testing.T, out *syncBuffer, text string) {
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(out.String(), text) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %q in:\n%s", text, out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestInterruptPipes(t *testing.T) {
	p := newProcess(t)

	// start an apply in a process group of its own, as a terminal would run it
	var out syncBuffer
	cmd := p.command("apply", "-input=false", "-auto-approve")
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())

	// interrupt the group, as Ctrl-C does, while the second resource is made
	waitFor(t, &out, "terraform_data.b: Provisioning with 'local-exec'")
	require.NoError(t, syscall.Kill(-cmd.Process.Pid, syscall.SIGINT))
	err := cmd.Wait()
	assert.Error(t, err)

	// optf served until Terraform stored its state, and released its lock
	assert.Contains(t, out.String(), "Interrupt received")
	p.unlocked()
	doc := p.document()
	require.NotNil(t, doc.Header.State)
	assert.Contains(t, string(doc.State), `"name": "a"`)
	assert.NoFileExists(t, filepath.Join(p.dir, "errored.tfstate"))
}

func TestInterruptTwiceOffline(t *testing.T) {
	p := newProcess(t)

	// start an apply, and lose the connection while it runs
	var out syncBuffer
	cmd := p.command("apply", "-input=false", "-auto-approve")
	cmd.Stdout = &out
	cmd.Stderr = &out
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, cmd.Start())
	waitFor(t, &out, "terraform_data.b: Provisioning with 'local-exec'")
	require.NoError(t, os.WriteFile(p.store+".offline", nil, 0600))

	// the first interrupt has Terraform store its state, which fails, and the
	// second one ends Terraform at once
	require.NoError(t, syscall.Kill(-cmd.Process.Pid, syscall.SIGINT))
	waitFor(t, &out, "the document failed, trying again in")
	require.NoError(t, syscall.Kill(-cmd.Process.Pid, syscall.SIGINT))
	waitFor(t, &out, "optf: still storing the state")

	// back online, optf stores the state it was left with
	require.NoError(t, os.Remove(p.store+".offline"))
	assert.Error(t, cmd.Wait())
	assert.Contains(t, out.String(), "the document worked on attempt")
	p.unlocked()
	doc := p.document()
	require.NotNil(t, doc.Header.State)
	assert.Contains(t, string(doc.State), `"name": "a"`)
	assert.NoFileExists(t, filepath.Join(p.dir, "errored.tfstate"))
}

func TestTerminal(t *testing.T) {
	p := newProcess(t)

	// run a plan in a terminal, as a person would
	cmd := p.command("apply", "-input=false")
	ptmx, err := pty.Start(cmd)
	require.NoError(t, err)
	defer ptmx.Close()
	var out syncBuffer
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(&out, ptmx)
	}()

	// confirm at the prompt, which must not be held back
	waitFor(t, &out, "Enter a value:")
	_, err = ptmx.Write([]byte("yes\r"))
	require.NoError(t, err)

	// Terraform runs in a terminal of its own, inside optf's
	waitFor(t, &out, "terraform_data.b: Provisioning with 'local-exec'")
	child, err := exec.Command("pgrep", "-P", strconv.Itoa(cmd.Process.Pid), "terraform").Output()
	require.NoError(t, err)
	outer, err := exec.Command("ps", "-o", "tty=", "-p", strconv.Itoa(cmd.Process.Pid)).Output()
	require.NoError(t, err)
	inner, err := exec.Command("ps", "-o", "tty=", "-p", strings.TrimSpace(string(child))).Output()
	require.NoError(t, err)
	assert.NotEqual(t, strings.TrimSpace(string(outer)), strings.TrimSpace(string(inner)))

	// interrupt with Ctrl-C while the second resource is made
	_, err = ptmx.Write([]byte{3})
	require.NoError(t, err)
	err = cmd.Wait()
	assert.Error(t, err)
	_ = ptmx.Close()
	wg.Wait()

	// the colours came through, the secret did not, and the state was stored
	assert.Contains(t, out.String(), "\x1b[")
	assert.Contains(t, out.String(), "Interrupt received")
	assert.NotContains(t, out.String(), testSecret)
	p.unlocked()
	doc := p.document()
	require.NotNil(t, doc.Header.State)
	assert.Contains(t, string(doc.State), `"name": "a"`)

	// a plan after it shows no secret either
	var plan bytes.Buffer
	cmd = p.command("plan", "-input=false")
	cmd.Stdout = &plan
	cmd.Stderr = &plan
	_ = cmd.Run()
	assert.NotContains(t, plan.String(), testSecret)
}
