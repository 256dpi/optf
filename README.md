# optf

**Terraform, with the state and the secrets kept in 1Password.**

optf is a drop-in for the `terraform` binary. You run `optf plan`, `optf apply` and every other command just as you would with Terraform, and optf keeps the workspace's state and its secret variables together in one 1Password document.

## Install

optf runs on macOS and Linux:

```sh
go install github.com/256dpi/optf@latest
```

Then turn on the SDK integration in the Developer settings of the 1Password app. optf asks for Touch ID once per run.

## Setup

Point the workspace's backend at optf:

```hcl
terraform {
  backend "http" {
    address = "http://127.0.0.1:7341/<vault>/<item>?account=<account>"
  }
}
```

- `<vault>` and `<item>` name where the document lives in 1Password.
- `7341` is the workspace's own port. Give each workspace its own, so they can run side by side.
- `account` is your 1Password account, as shown at the top of the app's sidebar. Leave it out to use `OP_ACCOUNT`.
- Add `&engine=tofu` to run OpenTofu instead of Terraform.

Then run `optf init`, which creates the document. Every other command refuses to run without it, so a typo in the address never starts you off with an empty state. If you change the address later, run `optf init -reconfigure`.

To sign in with a service account instead of the app, set `OP_SERVICE_ACCOUNT_TOKEN`. optf keeps the token to itself, so Terraform and its providers never see it.

## Usage

```
optf init                  create the document if needed, then run terraform init
optf plan, optf apply, …   run terraform with the state and the secrets
optf sec ls                list the secrets and the variables still missing one
optf sec set <name>        set a secret from a hidden prompt or from stdin
optf sec set               prompt for every variable still missing a secret
optf sec set -json         set many secrets at once from a JSON object on stdin
optf sec del <name>...     delete secrets, all of them or none
```

A secret named `api_key` reaches Terraform as the variable `api_key`. optf never prints a value. A piped value loses one trailing newline, so files work as they are:

```sh
optf sec set github_app_key < key.pem
```

`set -json` and `del` write the document once, so 1Password asks only once. Commands that need no state, such as `fmt`, `validate` and `version`, run without opening 1Password.

## Made for one person

optf is made for one person working on a workspace, not (yet) for teams.

- **The lock is local.** While optf uses a document, it locks a file in your cache directory (`optf/locks`). A second optf on the same machine is turned away at once, and the lock goes away when optf exits, however it exits, so there is never anything to unlock. Other machines don't see it.
- **Writes can race.** Before it writes the state, optf checks that no one else changed the document in the meantime. As 1Password has no compare-and-swap, a short window between that check and the write remains.

## Keeping secrets out of sight

- A variable that holds a secret must be declared `sensitive = true`, or optf refuses to run.
- optf also masks secret values in Terraform's output, for the places sensitivity doesn't reach, such as the output of a `terraform_data`.
- `plan -out` is refused, because Terraform writes the variables into the plan file in plain text.
- Commands that print the state (`state pull`, `show -json`, `output -raw`, `console`) can still show secrets that Terraform generated itself.
- A plain `terraform plan` fails with "connection refused" instead of quietly running against an empty state.
- 1Password keeps the item's earlier versions, so a deleted or replaced secret stays in its history.

## How it works

optf reads the backend address, loads the document from 1Password and serves the state on `127.0.0.1` at the address's port. It then runs Terraform with the secrets passed in as variables. Every request must carry a token made for that run, so no other process can read the state. When Terraform exits, optf stops serving and exits with Terraform's exit code.

The document is one line of JSON with the secrets and a checksum of the state, followed by the state exactly as Terraform wrote it, compressed with gzip:

```
{"optf":2,"secrets":{"stripe_key":"sk_live_…"},"state":{"size":2841127,"md5":"…","serial":812,"lineage":"…"}}
<the state, compressed>
```

1Password keeps the item's earlier versions, so an older state can be restored from the app. Without optf, `tail -n +2 <document> | gunzip` on the downloaded document gives you the plain state file.

- **Writes.** optf writes only when the state changed, and reads the document once per run, unless someone else changed it.
- **Bad connections.** When a call to 1Password fails, optf says so and repeats it, with growing pauses that add up to three minutes. Terraform waits meanwhile.
- **Failed writes.** If the state still can't be stored, it is saved to `errored.tfstate`, in plain text. Store it with `optf state push errored.tfstate`, then delete the file.
- **Ctrl-C.** In a terminal, colours, prompts and Ctrl-C work as usual. optf keeps serving until Terraform has stopped and saved its state. If a second Ctrl-C ends Terraform while the state is being stored, optf still finishes storing it.
- **Older documents.** v0.1.0 kept the state uncompressed. optf still reads such a document and compresses it with the next write, after which v0.1.0 refuses it, so update optf on every machine.

## Development

`make check` formats, vets, tests and lints. The tests run against the `terraform` on your `PATH`, with the document kept in memory or in a file instead of 1Password. The [example](example) workspace lets you try optf against your own 1Password.

## License

MIT, see [LICENSE.md](LICENSE.md).
