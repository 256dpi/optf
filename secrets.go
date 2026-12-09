package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"
)

// secretName matches a Terraform variable name.
var secretName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)

const secretsUsage = "usage: optf sec ls | optf sec set [name] | optf sec del <name>"

func (a *App) secrets(inv Invocation) (int, error) {
	// check arguments
	if len(inv.Rest) == 0 {
		return 2, errors.New(secretsUsage)
	}
	sub, args := inv.Rest[0], inv.Rest[1:]
	switch {
	case sub == "ls" && len(args) == 0:
	case sub == "set" && len(args) <= 1:
	case sub == "del" && len(args) == 1:
	default:
		return 2, errors.New(secretsUsage)
	}
	if len(args) == 1 && !secretName.MatchString(args[0]) {
		return 2, fmt.Errorf("%q is not a variable name", args[0])
	}

	// prepare context
	ctx := context.Background()

	// load config
	cfg, err := LoadConfig(inv.Dir)
	if err != nil {
		return 1, err
	}

	// open document
	store, err := a.Open(ctx, cfg)
	if err != nil {
		return 1, err
	}
	manager := NewManager(store)
	doc, exists, err := manager.Load(ctx)
	if err != nil {
		return 1, err
	}

	// run command
	switch {
	case sub == "ls":
		err = a.secretsList(cfg, doc, exists)
	case sub == "set" && len(args) == 1:
		err = a.secretsSet(ctx, cfg, manager, exists, args[0])
	case sub == "set":
		err = a.secretsSetMissing(ctx, cfg, manager, doc, exists)
	case sub == "del":
		err = a.secretsDelete(ctx, manager, exists, args[0])
	}
	if err != nil {
		return 1, err
	}

	return 0, nil
}

// secretsList lists the secrets and the variables still missing one, never a
// value.
func (a *App) secretsList(cfg *Config, doc *Document, exists bool) error {
	// note a missing document
	if !exists {
		a.logf("the document %s does not exist in 1Password yet; optf sec set or optf init creates it", cfg.Name())
	}

	// collect names
	names := map[string]bool{}
	for name := range doc.Header.Secrets {
		names[name] = true
	}
	for name, v := range cfg.Variables {
		if !v.Default {
			names[name] = true
		}
	}
	list := make([]string, 0, len(names))
	for name := range names {
		list = append(list, name)
	}
	sort.Strings(list)

	// print table
	w := tabwriter.NewWriter(a.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tSTATUS")
	for _, name := range list {
		_, _ = fmt.Fprintf(w, "%s\t%s\n", name, secretStatus(cfg, doc, name))
	}

	return w.Flush()
}

func secretStatus(cfg *Config, doc *Document, name string) string {
	v := cfg.Variables[name]
	_, set := doc.Header.Secrets[name]
	switch {
	case set && v == nil:
		return "set, no variable declared"
	case set && !v.Sensitive:
		return "set, NOT SENSITIVE: optf refuses to run"
	case set:
		return "set"
	default:
		return "missing"
	}
}

// secretsSet sets one secret, read from a hidden prompt or from stdin.
func (a *App) secretsSet(ctx context.Context, cfg *Config, manager *Manager, exists bool, name string) error {
	// read value
	value, err := a.readSecret(name)
	if err != nil {
		return err
	}
	if value == "" {
		return errors.New("the value is empty; nothing set")
	}

	// set secret
	err = manager.Update(ctx, true, func(doc *Document) (bool, error) {
		if doc.Locked() {
			return false, fmt.Errorf("a run holds the lock (%s); try again once it is done", doc.LockSummary())
		}
		if old, ok := doc.Header.Secrets[name]; ok && old == value {
			return false, nil
		}
		doc.Header.Secrets[name] = value
		return true, nil
	})
	if err != nil {
		return err
	}

	// report
	if !exists {
		a.logf("created the document %s in 1Password", cfg.Name())
	}
	a.logf("set %s", name)
	a.warnVariable(cfg, name)

	return nil
}

// secretsSetMissing prompts for each declared variable without a default that
// has no secret yet, and sets those given in one write.
func (a *App) secretsSetMissing(ctx context.Context, cfg *Config, manager *Manager, doc *Document, exists bool) error {
	// check terminal
	if a.Stdin == nil || !term.IsTerminal(int(a.Stdin.Fd())) {
		return errors.New("optf sec set without a name prompts for each missing secret, which needs a terminal; pipe a value with optf sec set <name> instead")
	}

	// find missing secrets
	var missing []string
	for name, v := range cfg.Variables {
		if _, ok := doc.Header.Secrets[name]; !ok && !v.Default {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) == 0 {
		a.logf("no declared variable is missing a secret")
		return nil
	}

	// prompt for values
	a.logf("%d variables have no secret yet; an empty value skips one", len(missing))
	values := map[string]string{}
	for _, name := range missing {
		value, err := a.readSecret(name)
		if err != nil {
			return err
		}
		if value != "" {
			values[name] = value
		}
	}
	if len(values) == 0 {
		a.logf("nothing set")
		return nil
	}

	// set secrets
	err := manager.Update(ctx, true, func(doc *Document) (bool, error) {
		if doc.Locked() {
			return false, fmt.Errorf("a run holds the lock (%s); try again once it is done", doc.LockSummary())
		}
		for name, value := range values {
			doc.Header.Secrets[name] = value
		}
		return true, nil
	})
	if err != nil {
		return err
	}

	// report
	if !exists {
		a.logf("created the document %s in 1Password", cfg.Name())
	}
	a.logf("set %d secrets", len(values))
	for _, name := range missing {
		if _, ok := values[name]; ok {
			a.warnVariable(cfg, name)
		}
	}

	return nil
}

// secretsDelete deletes a secret.
func (a *App) secretsDelete(ctx context.Context, manager *Manager, exists bool, name string) error {
	// check document
	if !exists {
		return fmt.Errorf("no secret %s", name)
	}

	// delete secret
	err := manager.Update(ctx, true, func(doc *Document) (bool, error) {
		if doc.Locked() {
			return false, fmt.Errorf("a run holds the lock (%s); try again once it is done", doc.LockSummary())
		}
		if _, ok := doc.Header.Secrets[name]; !ok {
			return false, fmt.Errorf("no secret %s", name)
		}
		delete(doc.Header.Secrets, name)
		return true, nil
	})
	if err != nil {
		return err
	}

	a.logf("deleted %s", name)

	return nil
}

// readSecret reads a value from a hidden prompt on a terminal, or else all of
// stdin, without one trailing newline.
func (a *App) readSecret(name string) (string, error) {
	// read from a pipe
	if a.Stdin == nil || !term.IsTerminal(int(a.Stdin.Fd())) {
		if a.Stdin == nil {
			return "", errors.New("no input")
		}
		data, err := io.ReadAll(a.Stdin)
		if err != nil {
			return "", err
		}
		value := strings.TrimSuffix(string(data), "\n")
		value = strings.TrimSuffix(value, "\r")
		return value, nil
	}

	// read from a hidden prompt
	_, _ = fmt.Fprintf(a.Stderr, "%s: ", name)
	data, err := term.ReadPassword(int(a.Stdin.Fd()))
	_, _ = fmt.Fprintln(a.Stderr)
	if err != nil {
		return "", err
	}

	return string(data), nil
}

func (a *App) warnVariable(cfg *Config, name string) {
	v := cfg.Variables[name]
	if v == nil {
		a.logf("note: no variable %s is declared, so Terraform ignores it", name)
	} else if !v.Sensitive {
		a.logf("note: %s is not declared sensitive = true, so optf refuses to run until it is", name)
	}
}
