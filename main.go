// Command optf is a drop-in for the terraform binary that keeps a workspace's
// state and secret variables in one 1Password document. Every Terraform
// command runs with its arguments unchanged, with the state served from
// 1Password through Terraform's http backend and the secrets passed in as
// variables.
//
// Usage:
//
//	optf <command> [args]   run terraform, e.g. optf plan
//	optf sec ls             list the secrets, never their values
//	optf sec set [name]     set a secret, or each one still missing
//	optf sec set -json      set the secrets of a JSON object read from stdin
//	optf sec del <name>...  delete secrets, all or none, in one write
//
// The workspace names its document, the 1Password account and the engine in
// its backend block:
//
//	terraform {
//	  backend "http" {
//	    address = "http://127.0.0.1:7341/<vault>/<item>?account=<account>&engine=terraform"
//	  }
//	}
package main

import (
	"os"
)

var version = "0.1.0"

func main() {
	// prepare app
	app := &App{
		Stdin:  os.Stdin,
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Open:   openOnePassword,
	}

	// run app
	code, err := app.Main(os.Args[1:])
	if err != nil {
		app.logf("%s", err)
		if code == 0 {
			code = 1
		}
	}

	os.Exit(code)
}
