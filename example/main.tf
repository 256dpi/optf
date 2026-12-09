# A workspace to try optf with, against your own 1Password. It makes only
# terraform_data resources, which live in the state and nowhere else.

terraform {
  backend "http" {
    # put in a vault of yours and your account, as named at the top of the
    # 1Password app's sidebar; optf init creates the item optf-example there
    address = "http://127.0.0.1:7340/OPTF/optf-example?account=sternenbauer"
  }
}

variable "api_key" {
  type      = string
  sensitive = true
}

variable "db_password" {
  type      = string
  sensitive = true
}

variable "delay" {
  type        = number
  default     = 0
  description = "How many seconds the slow resource takes, to try Ctrl-C."
}

resource "terraform_data" "service" {
  input = {
    api_key     = var.api_key
    db_password = var.db_password
  }
}

# Terraform 1.5.7 does not carry the input's sensitivity through to the
# output of a terraform_data, so this output prints the key in plain text,
# which optf conceals.
output "api_key" {
  value = terraform_data.service.output.api_key
}

# Runs again whenever the delay changes: optf apply -var delay=20, then Ctrl-C.
resource "terraform_data" "slow" {
  triggers_replace = var.delay

  provisioner "local-exec" {
    command = "sleep ${var.delay}"
  }
}
