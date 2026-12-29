# This file is the same for aws, gcp and azure. CI checks that.

variable "name" {
  description = "Prefix of all resource names."
  type        = string
  default     = "coap"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,15}$", var.name))
    error_message = "Use 2 to 16 of a-z, 0-9 and -, and start with a letter."
  }
}

variable "devices" {
  description = "Device names. Each one gets its own random key. Remove a name to refuse the device."
  type        = set(string)
  validation {
    condition     = length(var.devices) > 0 && alltrue([for d in var.devices : can(regex("^[A-Za-z0-9._:@-]{1,128}$", d))])
    error_message = "Give at least one name of 1 to 128 of a-z A-Z 0-9 . _ : @ -"
  }
}

variable "image" {
  description = "Container image of coap-gateway. Use a digest (name@sha256:...) in production."
  type        = string
  default     = "public.ecr.aws/z1r5e1u1/coap-gateway:0.3.0"
}

variable "function_url" {
  description = "Use this function and do not create one here. It can run on any cloud."
  type        = string
  default     = null
}

variable "function_token" {
  description = "COAP_TOKEN of function_url."
  type        = string
  default     = null
  sensitive   = true
}

variable "extra_routes" {
  description = "Send some paths to other functions, for example on another cloud. The longest path wins."
  type        = list(object({ path = string, url = string, token = string }))
  default     = []
  sensitive   = true
}

variable "oscore" {
  description = <<-EOT
    End-to-end encryption between the device and the function (RFC 8613). The function then refuses requests without
    it. This makes a table for the sequence numbers. Never delete a record of the table and never restore a backup of
    it: old numbers with the same keys break the encryption. Give the device a new name instead.
    If you replace only the table (tofu apply -replace), also replace each random_bytes.oscore.
  EOT
  type        = bool
  default     = false
}

resource "random_password" "token" {
  length  = 48
  special = false
}

resource "random_bytes" "key" {
  for_each = var.devices
  length   = 16
}

resource "random_bytes" "oscore" {
  for_each = local.oscore_devices
  length   = 16
  # A new, empty table must never see old keys: recorded commands would be valid again.
  keepers = { store = local.oscore_store }
}

locals {
  create_function = var.function_url == null
  oscore          = var.oscore && local.create_function
  oscore_devices  = local.oscore ? var.devices : toset([])
  # OSCORE permits 7 bytes, and names are longer.
  oscore_ids = { for name in local.oscore_devices : name => substr(sha256(name), 0, 14) }
  devices    = jsonencode({ for name, key in random_bytes.key : name => key.hex })
  routes = jsonencode(concat(var.extra_routes, [{
    path  = "/"
    url   = local.create_function ? local.own_function_url : var.function_url
    token = local.create_function ? random_password.token.result : var.function_token
  }]))
}

output "device_keys" {
  description = "Put each key into its device. Show them with: tofu output -json device_keys"
  value       = { for name, key in random_bytes.key : name => key.hex }
  sensitive   = true
}

output "oscore_keys" {
  description = "With oscore = true: put id (the Sender ID, hexadecimal) and secret into each device. The Recipient ID is 53."
  value       = { for name, id in local.oscore_ids : name => { id = id, secret = random_bytes.oscore[name].hex } }
  sensitive   = true
}
