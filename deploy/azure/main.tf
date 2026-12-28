# device --DTLS/UDP--> coap-gateway on Container Instances --HTTPS--> Azure Functions

terraform {
  required_version = ">= 1.9"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    random  = { source = "hashicorp/random", version = "~> 3.7" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

variable "subscription_id" {
  type = string
}

variable "region" {
  type = string
}

provider "azurerm" {
  subscription_id = var.subscription_id
  features {}
}

resource "random_string" "suffix" {
  length  = 8
  special = false
  upper   = false
}

resource "azurerm_resource_group" "main" {
  name     = var.name
  location = var.region
}

resource "azurerm_log_analytics_workspace" "main" {
  name                = "${var.name}-logs"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.region
  retention_in_days   = 30
}

# One instance: Container Instances has no UDP load balancer in front of it. Azure restarts it
# if the health check fails, and devices then make a new DTLS session.
resource "azurerm_container_group" "gateway" {
  name                = "${var.name}-gateway"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.region
  os_type             = "Linux"
  restart_policy      = "Always"
  ip_address_type     = "Public"
  dns_name_label      = "${var.name}-${random_string.suffix.result}"
  exposed_port {
    port     = 5684
    protocol = "UDP"
  }
  container {
    name   = "gateway"
    image  = var.image
    cpu    = 0.5
    memory = 1
    ports {
      port     = 5684
      protocol = "UDP"
    }
    environment_variables = {
      COAPS_LISTEN      = "0.0.0.0:5684"
      COAP_MAX_SESSIONS = "2000"         # Each one needs about 95 KB. All other limits together need about 550 MB.
      COAP_ADMIN_LISTEN = "0.0.0.0:9090" # Not in exposed_port, so it is not public.
    }
    secure_environment_variables = {
      COAP_DEVICES = local.devices
      COAP_ROUTES  = local.routes
    }
    liveness_probe {
      period_seconds    = 30
      failure_threshold = 3
      http_get {
        path   = "/healthz"
        port   = 9090
        scheme = "http"
      }
    }
  }
  diagnostics {
    log_analytics {
      workspace_id  = azurerm_log_analytics_workspace.main.workspace_id
      workspace_key = azurerm_log_analytics_workspace.main.primary_shared_key
    }
  }
}

# Function

data "archive_file" "function" {
  count       = local.create_function ? 1 : 0
  type        = "zip"
  source_dir  = "${path.module}/../function/dist/azure"
  output_path = "${path.module}/.terraform/function.zip"
}

resource "azurerm_storage_account" "function" {
  count                           = local.create_function ? 1 : 0
  name                            = "coap${random_string.suffix.result}"
  resource_group_name             = azurerm_resource_group.main.name
  location                        = var.region
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
}

resource "azurerm_storage_container" "function" {
  count              = local.create_function ? 1 : 0
  name               = "function"
  storage_account_id = azurerm_storage_account.function[0].id
}

# One entity for each device key, and one for its sequence numbers. See var.oscore. The storage account has copies in
# one place only. A copy in a second region can be old, and old numbers break the encryption.
resource "azurerm_storage_table" "oscore" {
  count              = local.oscore ? 1 : 0
  name               = "oscore"
  storage_account_id = azurerm_storage_account.function[0].id
}

resource "azurerm_storage_table_entity" "key" {
  for_each         = local.oscore_ids
  storage_table_id = azurerm_storage_table.oscore[0].id
  partition_key    = "key-${each.value}"
  row_key          = "coap"
  entity = {
    name   = each.key
    secret = random_bytes.oscore[each.key].hex
  }
}

resource "azurerm_service_plan" "function" {
  count               = local.create_function ? 1 : 0
  name                = "${var.name}-function"
  resource_group_name = azurerm_resource_group.main.name
  location            = var.region
  os_type             = "Linux"
  sku_name            = "FC1"
}

resource "azurerm_function_app_flex_consumption" "coap" {
  count                       = local.create_function ? 1 : 0
  name                        = "${var.name}-${random_string.suffix.result}"
  resource_group_name         = azurerm_resource_group.main.name
  location                    = var.region
  service_plan_id             = azurerm_service_plan.function[0].id
  storage_container_type      = "blobContainer"
  storage_container_endpoint  = "${azurerm_storage_account.function[0].primary_blob_endpoint}${azurerm_storage_container.function[0].name}"
  storage_authentication_type = "StorageAccountConnectionString"
  storage_access_key          = azurerm_storage_account.function[0].primary_access_key
  runtime_name                = "node"
  runtime_version             = "22"
  instance_memory_in_mb       = 512
  https_only                  = true
  zip_deploy_file             = data.archive_file.function[0].output_path
  app_settings = merge(
    { COAP_TOKEN = random_password.token.result },
    local.oscore ? { COAP_TABLE_CONNECTION = azurerm_storage_account.function[0].primary_connection_string } : {},
  )
  site_config {
    minimum_tls_version = "1.2"
  }
}

locals {
  own_function_url = one([for f in azurerm_function_app_flex_consumption.coap : "https://${f.default_hostname}/coap"])
}

output "endpoint" {
  value = "coaps://${azurerm_container_group.gateway.fqdn}"
}

locals {
  # Changes when the table for OSCORE is a different one. See random_bytes.oscore.
  oscore_store = "${var.subscription_id}/${var.name}/${random_string.suffix.result}"
}
