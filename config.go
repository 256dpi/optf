package main

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/zclconf/go-cty/cty"
)

// Config is what optf reads from a workspace's root module.
type Config struct {
	// Address is the backend address without its query, e.g.
	// "http://127.0.0.1:7341/Galaxy/galaxy".
	Address string

	// Port is the address's port, which optf serves the state on.
	Port int

	// Path is the address's path, escaped, e.g. "/Galaxy/galaxy".
	Path string

	// Vault and Item name the 1Password vault and item.
	Vault string
	Item  string

	// Account names the 1Password account for the desktop app, from the
	// address's account parameter.
	Account string

	// Engine is the binary to run, from the address's engine parameter, by
	// default terraform.
	Engine string

	// Variables are the declared variables by name.
	Variables map[string]*Variable
}

// Variable is what optf needs to know of a declared variable.
type Variable struct {
	Sensitive bool
	Default   bool
}

// Name returns the vault and item, for messages.
func (c *Config) Name() string {
	return c.Vault + "/" + c.Item
}

// Insensitive returns the names of the secrets whose variables are declared
// but not sensitive, sorted.
func (c *Config) Insensitive(secrets map[string]string) []string {
	var names []string
	for name := range secrets {
		v, ok := c.Variables[name]
		if ok && !v.Sensitive {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// LoadConfig reads the backend address and the variables from the root
// module's .tf and .tf.json files in dir. Override files are read last, so
// they win, as in Terraform.
func LoadConfig(dir string) (*Config, error) {
	// find files
	var files []string
	for _, pattern := range []string{"*.tf", "*.tf.json"} {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			return nil, err
		}
		files = append(files, matches...)
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no Terraform configuration in %s", dir)
	}

	// order override files last
	sort.SliceStable(files, func(i, j int) bool {
		return !isOverride(files[i]) && isOverride(files[j])
	})

	// prepare config
	cfg := &Config{
		Variables: map[string]*Variable{},
	}

	// read files
	parser := hclparse.NewParser()
	var backend *hcl.Block
	var cloud bool
	for _, file := range files {
		// parse file
		var f *hcl.File
		var diags hcl.Diagnostics
		if strings.HasSuffix(file, ".json") {
			f, diags = parser.ParseJSONFile(file)
		} else {
			f, diags = parser.ParseHCLFile(file)
		}
		if diags.HasErrors() {
			return nil, diags
		}

		// get blocks
		content, _, diags := f.Body.PartialContent(&hcl.BodySchema{
			Blocks: []hcl.BlockHeaderSchema{
				{Type: "terraform"},
				{Type: "variable", LabelNames: []string{"name"}},
			},
		})
		if diags.HasErrors() {
			return nil, diags
		}

		// handle blocks
		for _, block := range content.Blocks {
			switch block.Type {
			case "terraform":
				inner, _, diags := block.Body.PartialContent(&hcl.BodySchema{
					Blocks: []hcl.BlockHeaderSchema{
						{Type: "backend", LabelNames: []string{"type"}},
						{Type: "cloud"},
					},
				})
				if diags.HasErrors() {
					return nil, diags
				}
				for _, b := range inner.Blocks {
					if b.Type == "cloud" {
						backend, cloud = nil, true
					} else {
						backend, cloud = b, false
					}
				}
			case "variable":
				err := readVariable(cfg, block)
				if err != nil {
					return nil, err
				}
			}
		}
	}

	// check backend
	if cloud {
		return nil, errors.New(`the configuration has a cloud block; optf needs backend "http" { address = "http://127.0.0.1:<port>/<vault>/<item>" } in its place`)
	}
	if backend == nil {
		return nil, errors.New(`the configuration has no backend block; optf needs backend "http" { address = "http://127.0.0.1:<port>/<vault>/<item>" }`)
	}
	if backend.Labels[0] != "http" {
		return nil, fmt.Errorf(`the configuration has backend %q; optf needs backend "http" { address = "http://127.0.0.1:<port>/<vault>/<item>" }`, backend.Labels[0])
	}

	// read address
	attrs, _, diags := backend.Body.PartialContent(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "address"}},
	})
	if diags.HasErrors() {
		return nil, diags
	}
	attr, ok := attrs.Attributes["address"]
	if !ok {
		return nil, errors.New(`the http backend has no address; optf needs address = "http://127.0.0.1:<port>/<vault>/<item>"`)
	}
	value, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || value.Type() != cty.String || value.IsNull() {
		return nil, errors.New("the http backend's address must be a plain string")
	}

	// parse address
	err := parseAddress(cfg, value.AsString())
	if err != nil {
		return nil, err
	}

	return cfg, nil
}

func readVariable(cfg *Config, block *hcl.Block) error {
	// get attributes
	content, _, diags := block.Body.PartialContent(&hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{
			{Name: "sensitive"},
			{Name: "default"},
		},
	})
	if diags.HasErrors() {
		return diags
	}

	// get or add variable
	name := block.Labels[0]
	v := cfg.Variables[name]
	if v == nil {
		v = &Variable{}
		cfg.Variables[name] = v
	}

	// read sensitive
	if attr, ok := content.Attributes["sensitive"]; ok {
		value, diags := attr.Expr.Value(nil)
		if diags.HasErrors() || value.Type() != cty.Bool || value.IsNull() {
			return fmt.Errorf("variable %q: sensitive must be true or false", name)
		}
		v.Sensitive = value.True()
	}

	// read default
	if _, ok := content.Attributes["default"]; ok {
		v.Default = true
	}

	return nil
}

// addressParams are the parameters the address's query may carry.
var addressParams = map[string]bool{
	"account": true,
	"engine":  true,
}

func parseAddress(cfg *Config, address string) error {
	// prepare error
	invalid := fmt.Errorf(`the http backend's address %q is not of the form "http://127.0.0.1:<port>/<vault>/<item>[?account=<account>&engine=<engine>]"`, address)

	// parse URL
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Fragment != "" {
		return invalid
	}

	// parse port
	port, err := strconv.Atoi(u.Port())
	if err != nil || port <= 0 || port > 65535 {
		return invalid
	}

	// parse path
	segments := strings.Split(strings.Trim(u.EscapedPath(), "/"), "/")
	if len(segments) != 2 || segments[0] == "" || segments[1] == "" {
		return invalid
	}
	vault, err1 := url.PathUnescape(segments[0])
	item, err2 := url.PathUnescape(segments[1])
	if err1 != nil || err2 != nil {
		return invalid
	}

	// parse query
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return invalid
	}
	for key, values := range query {
		if !addressParams[key] {
			return fmt.Errorf("the http backend's address has the unknown parameter %q; optf knows account and engine", key)
		}
		if len(values) != 1 || values[0] == "" {
			return fmt.Errorf("the http backend's address must give %s once, with a value", key)
		}
	}

	// set config
	cfg.Path = "/" + segments[0] + "/" + segments[1]
	cfg.Address = "http://" + u.Host + cfg.Path
	cfg.Port = port
	cfg.Vault = vault
	cfg.Item = item
	cfg.Account = query.Get("account")
	cfg.Engine = query.Get("engine")
	if cfg.Engine == "" {
		cfg.Engine = "terraform"
	}

	return nil
}

func isOverride(file string) bool {
	base := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(file), ".json"), ".tf")
	return base == "override" || strings.HasSuffix(base, "_override")
}
