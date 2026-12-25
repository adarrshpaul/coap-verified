# Run with: tofu test. The Azure API is a mock, so this needs no account.
mock_provider "azurerm" {
  mock_resource "azurerm_log_analytics_workspace" {
    defaults = { workspace_id = "00000000-0000-0000-0000-000000000000" }
  }
  mock_resource "azurerm_storage_account" {
    defaults = {
      id                    = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/m/providers/Microsoft.Storage/storageAccounts/m"
      primary_blob_endpoint = "https://m.blob.core.windows.net/"
    }
  }
  mock_resource "azurerm_storage_table" {
    defaults = { id = "https://m.table.core.windows.net/Tables('oscore')" }
  }
  mock_resource "azurerm_service_plan" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/m/providers/Microsoft.Web/serverFarms/m" }
  }
  mock_resource "azurerm_function_app_flex_consumption" {
    defaults = { default_hostname = "own.example" }
  }
}

variables {
  subscription_id = "00000000-0000-0000-0000-000000000000"
  region          = "westeurope"
  image           = "example/coap-gateway:1"
  devices         = ["sensor-1"]
}

run "own_function" {
  assert {
    condition     = jsondecode(azurerm_container_group.gateway.container[0].secure_environment_variables["COAP_ROUTES"])[0].url == "https://own.example/coap"
    error_message = "the route must point to the function"
  }
  assert {
    condition     = [for p in azurerm_container_group.gateway.exposed_port : p.port] == [5684]
    error_message = "only CoAP is public"
  }
}

run "oscore" {
  variables {
    oscore = true
  }
  assert {
    condition     = azurerm_storage_table_entity.key["sensor-1"].entity["secret"] == output.oscore_keys["sensor-1"].secret
    error_message = "the function needs the key of the device"
  }
  assert {
    condition     = contains(keys(azurerm_function_app_flex_consumption.coap[0].app_settings), "COAP_TABLE_CONNECTION")
    error_message = "the function needs the table"
  }
  assert {
    condition     = azurerm_storage_account.function[0].account_replication_type == "LRS"
    error_message = "a copy in a second region can be old"
  }
}

run "a_new_table_has_new_keys" {
  variables {
    oscore = true
    name   = "other"
    old    = run.oscore.oscore_keys["sensor-1"].secret
  }
  assert {
    condition     = output.oscore_keys["sensor-1"].secret != var.old
    error_message = "old keys with an empty table make recorded commands valid again"
  }
}

run "function_on_another_cloud" {
  variables {
    function_url   = "https://coap-function.example.workers.dev/"
    function_token = "t"
  }
  assert {
    condition     = length(azurerm_function_app_flex_consumption.coap) == 0 && length(azurerm_storage_account.function) == 0
    error_message = "no function is necessary here"
  }
}
