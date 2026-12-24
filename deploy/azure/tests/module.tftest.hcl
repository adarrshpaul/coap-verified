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
