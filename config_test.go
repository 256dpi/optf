package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFiles(t *testing.T, files map[string]string) string {
	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0644))
	}
	return dir
}

func TestLoadConfig(t *testing.T) {
	dir := writeFiles(t, map[string]string{
		"main.tf": `
terraform {
  backend "http" {
    address = "http://127.0.0.1:7341/Sternen%20bauer/galaxy?account=sternenbauer&engine=tofu"
  }
}

variable "a" {
  sensitive = true
}

variable "b" {}

variable "c" {
  default = "x"
  validation {
    condition     = length(var.c) > 0
    error_message = "empty"
  }
}
`,
		"vars.tf.json": `{"variable": {"d": {"sensitive": true}}}`,
		"vars_override.tf": `
variable "b" {
  sensitive = true
}
`,
	})

	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, "http://127.0.0.1:7341/Sternen%20bauer/galaxy", cfg.Address)
	assert.Equal(t, 7341, cfg.Port)
	assert.Equal(t, "/Sternen%20bauer/galaxy", cfg.Path)
	assert.Equal(t, "Sternen bauer", cfg.Vault)
	assert.Equal(t, "galaxy", cfg.Item)
	assert.Equal(t, "sternenbauer", cfg.Account)
	assert.Equal(t, "tofu", cfg.Engine)
	assert.Equal(t, map[string]*Variable{
		"a": {Sensitive: true},
		"b": {Sensitive: true},
		"c": {Default: true},
		"d": {Sensitive: true},
	}, cfg.Variables)

	assert.Equal(t, []string{"c"}, cfg.Insensitive(map[string]string{"a": "1", "c": "2", "e": "3"}))
}

func TestLoadConfigErrors(t *testing.T) {
	for name, item := range map[string]struct {
		config string
		err    string
	}{
		"cloud": {
			config: `terraform {
  cloud {
    organization = "x"
  }
}`,
			err: "has a cloud block",
		},
		"none": {
			config: `variable "a" {}`,
			err:    "has no backend block",
		},
		"other": {
			config: `terraform {
  backend "gcs" {}
}`,
			err: `has backend "gcs"`,
		},
		"no address": {
			config: `terraform {
  backend "http" {}
}`,
			err: "has no address",
		},
		"bad host": {
			config: `terraform {
  backend "http" {
    address = "http://localhost:7341/a/b"
  }
}`,
			err: "is not of the form",
		},
		"unknown parameter": {
			config: `terraform {
  backend "http" {
    address = "http://127.0.0.1:7341/a/b?acount=x"
  }
}`,
			err: `unknown parameter "acount"`,
		},
		"repeated parameter": {
			config: `terraform {
  backend "http" {
    address = "http://127.0.0.1:7341/a/b?engine=a&engine=b"
  }
}`,
			err: "must give engine once",
		},
		"bad path": {
			config: `terraform {
  backend "http" {
    address = "http://127.0.0.1:7341/a"
  }
}`,
			err: "is not of the form",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{"main.tf": item.config})
			_, err := LoadConfig(dir)
			assert.ErrorContains(t, err, item.err)
		})
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	dir := writeFiles(t, map[string]string{"main.tf": `terraform {
  backend "http" {
    address = "http://127.0.0.1:7341/a/b/"
  }
}`})
	cfg, err := LoadConfig(dir)
	require.NoError(t, err)
	assert.Equal(t, "http://127.0.0.1:7341/a/b", cfg.Address)
	assert.Equal(t, "", cfg.Account)
	assert.Equal(t, "terraform", cfg.Engine)
}

func TestParseArgs(t *testing.T) {
	assert.Equal(t, Invocation{
		Args:    []string{"-chdir=infra", "plan", "-var=x"},
		Dir:     "infra",
		Command: "plan",
		Rest:    []string{"-var=x"},
	}, ParseArgs([]string{"-chdir=infra", "plan", "-var=x"}))

	inv := ParseArgs([]string{"-version"})
	assert.True(t, inv.Global)
	assert.Equal(t, "", inv.Command)

	inv = ParseArgs([]string{"sec", "set", "a"})
	assert.Equal(t, "sec", inv.Command)
	assert.Equal(t, []string{"set", "a"}, inv.Rest)
}
