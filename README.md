# optf

**A drop-in for the terraform binary that keeps a workspace's state and secret variables in one 1Password document.**

`optf plan`, `optf apply` and every other Terraform command run Terraform with their arguments unchanged. The state is served from 1Password through Terraform's built-in `http` backend, and the secrets are passed in as variables. `optf sec` manages the secrets and never prints a value. The design, the requirements behind it and the alternatives weighed are on the optf Design page in the stack space (`emspace://stack/pages/design/optf`).

## Setup

Install it with `go install github.com/sternenbauer/optf@latest`, and in the 1Password app turn on the integration with the SDKs in the Developer settings. optf then asks for Touch ID once per run.

The workspace configures optf in its backend block, in place of a `cloud` block or another backend:

```hcl
terraform {
  backend "http" {
    address = "http://127.0.0.1:7341/<vault>/<item>?account=<account>"
  }
}
```

The path names the 1Password vault and item, and the port is the workspace's own, so two workspaces can run at once. The query takes two parameters:

- `account`: the 1Password account, as named at the top of the app's sidebar, or its UUID. Without it, optf reads `OP_ACCOUNT`, as the `op` CLI does.
- `engine`: the binary to run, `terraform` by default; `engine=tofu` runs OpenTofu.

A service account signs in in place of the app when `OP_SERVICE_ACCOUNT_TOKEN` holds its token, which as a credential stays out of the configuration. A plain `terraform plan` fails with "connection refused", rather than running against an empty local state. Changing the address, its query included, changes the backend's configuration, so Terraform asks for `optf init -reconfigure`.

`optf init` creates the document if it does not exist; every other command refuses to run without it, so a mistyped address does not start from an empty state.

## Commands

```
optf init                        create the document if needed, then terraform init
optf plan, optf apply, …         run terraform with the state and the secrets
optf sec ls                      list the secrets and the variables missing one, never a value
optf sec set <name>              set a secret, from a hidden prompt or from stdin
optf sec set                     prompt for each declared variable that has no secret yet
optf sec set -json               set the secrets of a JSON object read from stdin, in one write
optf sec del <name>...           delete secrets, all or none, in one write
```

A secret `name` reaches Terraform as `TF_VAR_name`. A value piped in loses one trailing newline: `optf sec set gh_app_pem_file < key.pem`. `optf sec set -json` takes many at once from a JSON object of names and string values, kept exactly as given, and writes the document once, so 1Password asks once; it checks the whole object before it opens 1Password, and its errors name a position or a name, never a value. Pipe it straight from where the values are, such as `jq`, so they never touch the disk. `optf sec del` takes any number of names and deletes them in one write; if one is not in the document, it deletes none and names every missing one. `fmt`, `get`, `validate`, `version`, `login`, `logout`, `help` and the global `-help` and `-version` run as they are, without opening 1Password.

## How it works

**The document.** One file in two parts: a header of one line of compact JSON, then, after its newline, the state exactly as Terraform posted it. optf never decodes and re-encodes the state, so it stays byte for byte what Terraform wrote.

```
{"optf":1,"secrets":{"stripe_key":"sk_live_…"},"state":{"size":2841127,"md5":"…","serial":812,"lineage":"…"}}
{
  "version": 4,
  …
}
```

The header records the state's size and MD5, which catch a truncated or damaged document on read, and its serial and lineage. 1Password's item history keeps the earlier versions and restores them in the app. Without optf, `tail -n +2` on the downloaded document gives the state file and `head -1 | jq` the header.

**A run.** optf reads the backend address from the root module, takes the document's lock, reads the document, serves the state on `127.0.0.1` at the address's port, and runs Terraform with the secrets as variables and a token made for the run in `TF_HTTP_*`. Every request must carry the token, so no other local process can read the state off the port. When Terraform exits, optf stops serving and exits with Terraform's exit code.

**The lock.** A run, and an `optf sec set` or `del`, holds the document's lock on this machine while it uses the document: an advisory lock the operating system holds on a file in the user's cache directory (`optf/locks`), so another optf that wants the document is refused at once, with what holds it. The operating system releases the lock when optf exits, however it exits, so a lock is never left behind and nothing needs unlocking. Terraform takes no lock of its own, and the document is not written to lock it, so a run writes only when the state changes.

**Writes.** Before a state write, optf reads the document again and refuses if its header changed since the run read it: another machine, which the lock does not hold off, wrote in between. 1Password has no compare-and-swap, so a short window between the check and the write remains. A state identical to the stored one is not written again. When a write fails, Terraform saves the state to `errored.tfstate`, and `optf state push errored.tfstate` stores it.

**Ctrl-C.** On a terminal, Terraform runs in a pseudo-terminal of its own, so its colours and prompts work, and Ctrl-C reaches it as an interrupt through it. optf keeps serving until Terraform has stopped and stored its state.

## Never printed

- optf refuses to run while a variable that holds a secret is not declared `sensitive = true`, so Terraform shows `(sensitive value)` in its place.
- optf masks every secret value of four bytes or more in Terraform's output as a second safety net, values with newlines also as a terminal shows them. Sensitivity does not reach everything: in Terraform 1.5.7 the `output` of a `terraform_data` is not sensitive even when its `input` is.
- `plan -out` is refused, as Terraform writes the variables into a saved plan file in plain text.
- Commands that print the state (`state pull`, `show -json`, `output -raw`, `console`) still print the secrets Terraform generated, which optf does not know.

## Development

`make check` formats, vets, tests and lints. The tests run optf against the `terraform` on the `PATH`, with the document in memory or in a file in place of 1Password, including an apply interrupted with Ctrl-C through pipes and through a terminal.
