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
  mock_resource "aws_dynamodb_table" {
    defaults = { arn = "arn:aws:dynamodb:eu-west-1:123456789012:table/m" }
  }
  mock_resource "aws_service_discovery_service" {
    defaults = { arn = "arn:aws:servicediscovery:eu-west-1:123456789012:service/srv-m" }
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

run "tasks_find_each_other" {
  assert {
    condition     = strcontains(aws_ecs_task_definition.gateway.container_definitions, "gateway.coap.internal:5685") && strcontains(aws_ecs_task_definition.gateway.container_definitions, "COAP_CLUSTER_KEY")
    error_message = "the gateway needs the names and the key of the cluster"
  }
  assert {
    condition     = length(random_bytes.cluster.hex) == 64 && !strcontains(aws_ecs_task_definition.gateway.container_definitions, random_bytes.cluster.hex)
    error_message = "the cluster key is a secret"
  }
  assert {
    condition     = alltrue([for r in aws_security_group.gateway.ingress : r.self && length(coalesce(r.cidr_blocks, [])) == 0 if r.from_port == 5685])
    error_message = "only gateways can use the cluster port"
  }
  assert {
    condition     = length(aws_dynamodb_table.oscore) == 0
    error_message = "the table is only for OSCORE"
  }
}

run "oscore" {
  variables {
    oscore = true
  }
  assert {
    condition     = length(aws_dynamodb_table_item.key) == 2 && length(output.oscore_keys["sensor-1"].id) == 14
    error_message = "each device needs a key and an ID of 7 bytes"
  }
  assert {
    condition     = random_bytes.oscore["sensor-1"].hex != random_bytes.key["sensor-1"].hex
    error_message = "OSCORE and DTLS must not share a key"
  }
  assert {
    condition     = aws_lambda_function.coap[0].environment[0].variables["COAP_TABLE"] == "coap-oscore"
    error_message = "the function needs the table"
  }
  assert {
    condition     = length(aws_dynamodb_table.oscore[0].ttl) == 0 || !coalesce(aws_dynamodb_table.oscore[0].ttl[0].enabled, false)
    error_message = "a record that expires makes old numbers valid again"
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

# Cloud Map gives at most 8 addresses. During an update, there are two times as many tasks.
run "dns_shows_all_tasks" {
  variables {
    instances = 5
  }
  command         = plan
  expect_failures = [var.instances]
}
