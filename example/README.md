# Example

A workspace to try optf with, against your own 1Password. It makes only `terraform_data` resources, which live in the state and nowhere else, so nothing outside the 1Password item is created.

## Setup

1. Install optf from the repository's root: `make install`.
2. In the 1Password app, turn on the integration with the SDKs in the Developer settings.
3. In `main.tf`, put a vault of yours and your account into the backend address: `http://127.0.0.1:7340/<vault>/optf-example?account=<account>`, the account as named at the top of the app's sidebar.

## Things to try

All commands run in this directory.

- **Create the document.** `optf init` creates the Document item `optf-example` in the vault, asking for Touch ID, then runs `terraform init`. `optf plan` before it refuses to run without the document.
- **Set the secrets.** `optf sec ls` lists `api_key` and `db_password` as missing. `optf sec set` prompts for both, hidden; `echo value | optf sec set api_key` sets one from stdin. Neither ever prints a value.
- **Apply.** `optf apply`. The output `api_key` shows `<concealed by optf>`: Terraform prints the key there, as its sensitivity does not reach a `terraform_data`'s output, and optf masks it.
- **Look at the document.** Download `optf-example` from 1Password: `head -1 optf-example | jq` shows the header with the secrets and the state's size, MD5 and serial, and `tail -n +2 optf-example` the state exactly as Terraform wrote it. Each apply adds a version to the item's history in 1Password.
- **No changes.** `optf plan` again shows no changes, and the unchanged state is not written again. Taking and releasing the lock are writes of their own, though, so each run adds two versions to the item's history.
- **Interrupt.** `optf apply -var delay=20`, confirm, and press Ctrl-C while the slow resource sleeps. Terraform stops cleanly, and `optf state list` shows what it stored; the item's header shows `"lock":null` again.
- **The lock.** Run `optf apply -var delay=30` and, while it sleeps, `optf sec set api_key` in a second terminal: it is refused while the run holds the lock. A second `optf plan` in the same directory does not even start, as the first run holds the port. A lock left behind is cleared with `optf force-unlock <ID>`.
- **Refusals.** Remove `sensitive = true` from `db_password`: optf refuses to run and names it. `optf plan -out=plan` is refused, as a saved plan holds the variables in plain text.
- **Plain Terraform.** `terraform plan` fails with "connection refused": without optf there is no state, rather than an empty one.
- **OpenTofu.** With OpenTofu installed (`brew install opentofu`), add `&engine=tofu` to the address and run `optf init -reconfigure`: the same commands then run OpenTofu on the same document.

## Clean up

`optf destroy`, then delete the item `optf-example` in 1Password and run `rm -rf .terraform .terraform.lock.hcl`.
