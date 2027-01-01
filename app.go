package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// passthrough are the commands that need neither the state nor the variables,
// which run as they are, without opening 1Password.
var passthrough = map[string]bool{
	"":         true,
	"fmt":      true,
	"get":      true,
	"help":     true,
	"login":    true,
	"logout":   true,
	"validate": true,
	"version":  true,
}

// App runs optf with its inputs and outputs, so that tests can run it in
// process.
type App struct {
	Stdin  *os.File
	Stdout io.Writer
	Stderr io.Writer

	// Open opens the workspace's document.
	Open func(ctx context.Context, cfg *Config) (Store, error)

	// LockDir is the directory of the lock files, by default in the user's
	// cache directory.
	LockDir string

	raw atomic.Bool
}

// Invocation is the command line, split as Terraform splits it.
type Invocation struct {
	// Args are all arguments, passed to the engine unchanged.
	Args []string

	// Dir is the -chdir directory, or ".".
	Dir string

	// Command is the subcommand, or empty.
	Command string

	// Rest are the arguments after the subcommand.
	Rest []string

	// Global is set when a global option other than -chdir is given, such as
	// -help or -version.
	Global bool
}

// ParseArgs splits a command line into Terraform's global options, the
// subcommand and its arguments.
func ParseArgs(args []string) Invocation {
	inv := Invocation{
		Args: args,
		Dir:  ".",
	}
	for i, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			inv.Command = arg
			inv.Rest = args[i+1:]
			break
		}
		if dir, ok := strings.CutPrefix(strings.TrimLeft(arg, "-"), "chdir="); ok {
			inv.Dir = dir
		} else {
			inv.Global = true
		}
	}
	return inv
}

// Main runs optf and returns the exit code.
func (a *App) Main(args []string) (int, error) {
	// parse arguments
	inv := ParseArgs(args)

	// manage secrets
	if inv.Command == "sec" {
		return a.secrets(inv)
	}

	// run commands that need nothing as they are, with the engine the
	// address names if the configuration can be read
	if inv.Global || passthrough[inv.Command] {
		engine := "terraform"
		if cfg, err := LoadConfig(inv.Dir); err == nil {
			engine = cfg.Engine
		}
		return a.runPlain(engine, args)
	}

	return a.run(inv)
}

func (a *App) run(inv Invocation) (int, error) {
	// prepare context
	ctx := context.Background()

	// refuse saved plans
	if inv.Command == "plan" {
		for _, arg := range inv.Rest {
			if arg == "-out" || arg == "--out" || strings.HasPrefix(arg, "-out=") || strings.HasPrefix(arg, "--out=") {
				return 1, fmt.Errorf("refusing plan -out: Terraform writes the variables into a saved plan in plain text")
			}
		}
	}

	// load config
	cfg, err := LoadConfig(inv.Dir)
	if err != nil {
		return 1, err
	}

	// hold the document's lock for the whole run, before reading it
	lock, err := AcquireLock(a.lockDir(), cfg, inv.Command)
	if err != nil {
		return 1, err
	}
	defer lock.Release()

	// open document
	store, err := a.Open(ctx, cfg)
	if err != nil {
		return 1, err
	}
	manager := NewManager(store, a.logf)
	doc, exists, err := manager.Load(ctx)
	if err != nil {
		return 1, err
	}

	// create a missing document only on init, so a mistyped address does not
	// quietly start from an empty state
	if !exists {
		if inv.Command != "init" {
			return 1, fmt.Errorf("the document %s does not exist in 1Password; optf init creates it", cfg.Name())
		}
		err = manager.Update(ctx, true, func(*Document) (bool, error) {
			return true, nil
		})
		if err != nil {
			return 1, err
		}
		doc = manager.Document()
		a.logf("created the document %s in 1Password", cfg.Name())
	}

	// refuse secrets that Terraform would print
	if names := cfg.Insensitive(doc.Header.Secrets); len(names) > 0 {
		return 1, fmt.Errorf("refusing to run: these variables hold secrets but are not declared sensitive = true: %s", strings.Join(names, ", "))
	}

	// serve state
	server, err := StartServer(cfg, manager, a.logf)
	if err != nil {
		return 1, err
	}
	defer server.Close()

	// run engine
	started := time.Now()
	code, err := a.runEngine(cfg.Engine, inv.Args, environment(os.Environ(), server.Env(), doc.Header.Secrets), values(doc.Header.Secrets))
	server.Close()

	// save a state that could not be stored after Terraform had gone, as
	// Terraform does itself otherwise
	errored := filepath.Join(inv.Dir, "errored.tfstate")
	if state := server.Abandoned(); state != nil {
		err := os.WriteFile(errored, state, 0600)
		if err != nil {
			a.logf("could not save the state: %s", err)
		}
	}

	// point at a state that could not be stored
	info, statErr := os.Stat(errored)
	if statErr == nil && info.ModTime().After(started) {
		a.logf("the state could not be stored and was saved to errored.tfstate, in plain text; store it with optf state push errored.tfstate, then delete the file")
	}

	return code, err
}

func (a *App) lockDir() string {
	if a.LockDir != "" {
		return a.LockDir
	}
	return defaultLockDir()
}

func (a *App) logf(format string, args ...any) {
	// on a terminal in raw mode, a line needs its carriage return
	end := "\n"
	if a.raw.Load() {
		end = "\r\n"
	}
	_, _ = fmt.Fprintf(a.Stderr, "optf: "+format+end, args...)
}

// environment returns the engine's environment: optf's own, without the
// backend settings and variables it sets and without the service account token
// it signs in with, which would reach every provider, then those.
func environment(base, backend []string, secrets map[string]string) []string {
	// copy environment
	env := make([]string, 0, len(base)+len(backend)+len(secrets))
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "TF_HTTP_") || key == "OP_SERVICE_ACCOUNT_TOKEN" {
			continue
		}
		if name, ok := strings.CutPrefix(key, "TF_VAR_"); ok {
			if _, ok := secrets[name]; ok {
				continue
			}
		}
		env = append(env, kv)
	}

	// add backend settings
	env = append(env, backend...)

	// add variables
	names := make([]string, 0, len(secrets))
	for name := range secrets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		env = append(env, "TF_VAR_"+name+"="+secrets[name])
	}

	return env
}

func values(secrets map[string]string) []string {
	list := make([]string, 0, len(secrets))
	for _, value := range secrets {
		list = append(list, value)
	}
	return list
}
