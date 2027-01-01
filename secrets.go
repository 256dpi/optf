package main

import (
	"context"
	"encoding/json"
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

const secretsUsage = "usage: optf sec ls | optf sec set [name] | optf sec set -json | optf sec del <name>..."

// errSecretsUsage is returned for an optf sec command line it does not know.
//
//lint:ignore ST1005 the usage ends with the ellipsis of <name>...
var errSecretsUsage = errors.New(secretsUsage)

func (a *App) secrets(inv Invocation) (int, error) {
	// check arguments
	if len(inv.Rest) == 0 {
		return 2, errSecretsUsage
	}
	sub, args := inv.Rest[0], inv.Rest[1:]
	switch {
	case sub == "ls" && len(args) == 0:
	case sub == "set" && len(args) <= 1:
	case sub == "del" && len(args) >= 1:
	default:
		return 2, errSecretsUsage
	}
	batch := sub == "set" && len(args) == 1 && (args[0] == "-json" || args[0] == "--json")
	if !batch {
		seen := map[string]bool{}
		for _, name := range args {
			if !secretName.MatchString(name) {
				return 2, fmt.Errorf("%q is not a variable name", name)
			}
			if seen[name] {
				return 2, fmt.Errorf("%s is named twice", name)
			}
			seen[name] = true
		}
	}

	// read a batch before opening 1Password, so bad input asks for nothing
	var values map[string]string
	if batch {
		var err error
		values, err = a.readSecretsJSON()
		if err != nil {
			return 1, err
		}
	}

	// prepare context
	ctx := context.Background()

	// load config
	cfg, err := LoadConfig(inv.Dir)
	if err != nil {
		return 1, err
	}

	// hold the document's lock while writing
	if sub != "ls" {
		lock, err := AcquireLock(a.lockDir(), cfg, "sec "+sub)
		if err != nil {
			return 1, err
		}
		defer lock.Release()
	}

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

	// run command
	switch {
	case sub == "ls":
		err = a.secretsList(cfg, doc, exists)
	case batch:
		err = a.secretsSetBatch(ctx, cfg, manager, exists, values)
	case sub == "set" && len(args) == 1:
		err = a.secretsSet(ctx, cfg, manager, exists, args[0])
	case sub == "set":
		err = a.secretsSetMissing(ctx, cfg, manager, doc, exists)
	case sub == "del":
		err = a.secretsDelete(ctx, cfg, manager, exists, args)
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

// secretsSetBatch sets the secrets of a batch in one write, leaving out those
// that already hold their value.
func (a *App) secretsSetBatch(ctx context.Context, cfg *Config, manager *Manager, exists bool, values map[string]string) error {
	// set secrets
	var changed []string
	err := manager.Update(ctx, true, func(doc *Document) (bool, error) {
		changed = changed[:0]
		for name, value := range values {
			if old, ok := doc.Header.Secrets[name]; ok && old == value {
				continue
			}
			doc.Header.Secrets[name] = value
			changed = append(changed, name)
		}
		return len(changed) > 0, nil
	})
	if err != nil {
		return err
	}

	// report
	if !exists && len(changed) > 0 {
		a.logf("created the document %s in 1Password", cfg.Name())
	}
	sort.Strings(changed)
	if len(changed) == 0 {
		a.logf("all %d secrets already hold their values; nothing set", len(values))
	} else {
		a.logf("set %d secrets: %s", len(changed), strings.Join(changed, ", "))
	}
	if unchanged := len(values) - len(changed); unchanged > 0 && len(changed) > 0 {
		a.logf("%d already held their values", unchanged)
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		a.warnVariable(cfg, name)
	}

	return nil
}

// secretsDelete deletes the named secrets in one write. If any of them is not
// in the document, it deletes none, so a mistyped name does not leave a batch
// half done.
func (a *App) secretsDelete(ctx context.Context, cfg *Config, manager *Manager, exists bool, names []string) error {
	// check document
	if !exists {
		return fmt.Errorf("no secret %s; nothing deleted", strings.Join(names, ", "))
	}

	// delete secrets
	err := manager.Update(ctx, true, func(doc *Document) (bool, error) {
		var missing []string
		for _, name := range names {
			if _, ok := doc.Header.Secrets[name]; !ok {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			return false, fmt.Errorf("no secret %s; nothing deleted", strings.Join(missing, ", "))
		}
		for _, name := range names {
			delete(doc.Header.Secrets, name)
		}
		return true, nil
	})
	if err != nil {
		return err
	}

	// report
	a.logf("deleted %s", strings.Join(names, ", "))
	for _, name := range names {
		if v := cfg.Variables[name]; v != nil && !v.Default {
			a.logf("note: %s is still declared without a default, so Terraform will ask for it", name)
		}
	}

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

// readSecretsJSON reads a JSON object of names and values from stdin. Its
// errors name a position or a name, never a value.
func (a *App) readSecretsJSON() (map[string]string, error) {
	// check input
	if a.Stdin == nil || term.IsTerminal(int(a.Stdin.Fd())) {
		return nil, errors.New("optf sec set -json reads a JSON object of names and values from stdin, which needs a pipe")
	}

	// read input
	data, err := io.ReadAll(a.Stdin)
	if err != nil {
		return nil, err
	}

	// decode object
	var raw map[string]json.RawMessage
	err = json.Unmarshal(data, &raw)
	var syntaxErr *json.SyntaxError
	switch {
	case errors.As(err, &syntaxErr):
		return nil, fmt.Errorf("stdin is not valid JSON, at byte %d", syntaxErr.Offset)
	case err != nil:
		return nil, errors.New("stdin is not a JSON object of names and string values")
	case len(raw) == 0:
		return nil, errors.New("stdin holds no secrets; nothing set")
	}

	// decode and check names and values
	names := make([]string, 0, len(raw))
	for name := range raw {
		names = append(names, name)
	}
	sort.Strings(names)
	values := make(map[string]string, len(raw))
	for _, name := range names {
		if !secretName.MatchString(name) {
			return nil, fmt.Errorf("%q is not a variable name", name)
		}
		var value string
		if json.Unmarshal(raw[name], &value) != nil {
			return nil, fmt.Errorf("the value of %s is not a string", name)
		}
		if value == "" {
			return nil, fmt.Errorf("the value of %s is empty; nothing set", name)
		}
		values[name] = value
	}

	return values, nil
}

func (a *App) warnVariable(cfg *Config, name string) {
	v := cfg.Variables[name]
	if v == nil {
		a.logf("note: no variable %s is declared, so Terraform ignores it", name)
	} else if !v.Sensitive {
		a.logf("note: %s is not declared sensitive = true, so optf refuses to run until it is", name)
	}
}
