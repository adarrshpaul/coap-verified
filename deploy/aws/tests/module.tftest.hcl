# Run with: tofu test. The AWS API is a mock, so this needs no account.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["x-1a", "x-1b"] }
  }
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{}" }
  }
  mock_resource "aws_iam_role" {
    defaults = { arn = "arn:aws:iam::123456789012:role/mock" }
  }
  mock_resource "aws_lb" {
    defaults = { arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:loadbalancer/net/m/1" }
  }
  mock_resource "aws_lb_target_group" {
    defaults = { arn = "arn:aws:elasticloadbalancing:eu-west-1:123456789012:targetgroup/m/1" }
  }
  mock_resource "aws_lambda_function_url" {
    defaults = { function_url = "https://own.example/" }
  }
}

variables {
  region  = "eu-west-1"
  image   = "example/coap-gateway:1"
  devices = ["sensor-1", "sensor-2"]
}

run "own_function" {
  assert {
    condition     = length(random_bytes.key) == 2 && random_bytes.key["sensor-1"].hex != random_bytes.key["sensor-2"].hex
    error_message = "each device needs its own key"
  }
  assert {
    condition     = jsondecode(aws_secretsmanager_secret_version.gateway["routes"].secret_string)[0].url == "https://own.example/"
    error_message = "the route must point to the function"
  }
  assert {
    condition     = !strcontains(aws_ecs_task_definition.gateway.container_definitions, random_password.token.result) && !strcontains(aws_ecs_task_definition.gateway.container_definitions, random_bytes.key["sensor-1"].hex)
    error_message = "the task definition must not contain secrets"
  }
  assert {
    condition     = aws_lb_target_group.gateway.stickiness[0].type == "source_ip"
    error_message = "a DTLS session needs the same task"
  }
}

run "function_on_another_cloud" {
  variables {
    function_url   = "https://coap-function.example.workers.dev/"
    function_token = "from-the-other-cloud"
    extra_routes   = [{ path = "/telemetry", url = "https://gcp.example/", token = "t" }]
  }
  assert {
    condition     = length(aws_lambda_function.coap) == 0
    error_message = "no function is necessary here"
  }
  assert {
    condition = [for r in jsondecode(aws_secretsmanager_secret_version.gateway["routes"].secret_string) : r.url] == [
      "https://gcp.example/", "https://coap-function.example.workers.dev/"
    ]
    error_message = "wrong routes"
  }
}

run "bad_device_name" {
  command = plan
  variables {
    devices = ["has space"]
  }
  expect_failures = [var.devices]
}
