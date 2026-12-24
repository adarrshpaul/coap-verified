# device --DTLS/UDP--> Network Load Balancer --> coap-gateway on Fargate --HTTPS--> Lambda

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    random  = { source = "hashicorp/random", version = "~> 3.7" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

variable "region" {
  type = string
}

variable "instances" {
  description = "Gateway tasks, in two availability zones."
  type        = number
  default     = 2
}

variable "allowed_cidrs" {
  description = "Networks that devices connect from."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "alarm_topic_arn" {
  description = "SNS topic for the alarm. Without it, the alarm only shows in CloudWatch."
  type        = string
  default     = null
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { app = var.name }
  }
}

# Network

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "main" {
  cidr_block           = "10.10.0.0/16"
  enable_dns_hostnames = true
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
}

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.main.id
  cidr_block        = cidrsubnet(aws_vpc.main.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.available.names[count.index]
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.main.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "gateway" {
  name        = "${var.name}-gateway"
  description = "coap-gateway"
  vpc_id      = aws_vpc.main.id
  ingress {
    description = "CoAP with DTLS"
    protocol    = "udp"
    from_port   = 5684
    to_port     = 5684
    cidr_blocks = var.allowed_cidrs
  }
  ingress {
    description = "Health checks and metrics, from the VPC only"
    protocol    = "tcp"
    from_port   = 9090
    to_port     = 9090
    cidr_blocks = [aws_vpc.main.cidr_block]
  }
  egress {
    description = "HTTPS to functions, logs, secrets and the image registry"
    protocol    = "tcp"
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_lb" "udp" {
  name                             = var.name
  load_balancer_type               = "network"
  subnets                          = aws_subnet.public[*].id
  enable_cross_zone_load_balancing = true
}

resource "aws_lb_target_group" "gateway" {
  name                 = var.name
  protocol             = "UDP"
  port                 = 5684
  target_type          = "ip"
  vpc_id               = aws_vpc.main.id
  deregistration_delay = 30
  # A DTLS session lives in one task, so a device must always reach the same task.
  stickiness {
    type    = "source_ip"
    enabled = true
  }
  # UDP has no health check of its own.
  health_check {
    protocol            = "HTTP"
    port                = "9090"
    path                = "/readyz"
    interval            = 10
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }
}

resource "aws_lb_listener" "udp" {
  load_balancer_arn = aws_lb.udp.arn
  protocol          = "UDP"
  port              = 5684
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.gateway.arn
  }
}

# Secrets

resource "aws_secretsmanager_secret" "gateway" {
  for_each                = toset(["devices", "routes"])
  name_prefix             = "${var.name}-${each.key}-"
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "gateway" {
  for_each      = aws_secretsmanager_secret.gateway
  secret_id     = each.value.id
  secret_string = each.key == "devices" ? local.devices : local.routes
}

# Gateway

resource "aws_cloudwatch_log_group" "gateway" {
  name              = "/${var.name}/gateway"
  retention_in_days = 30
}

data "aws_iam_policy_document" "assume" {
  for_each = toset(["ecs-tasks", "lambda"])
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["${each.key}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name_prefix        = "${var.name}-gateway-"
  assume_role_policy = data.aws_iam_policy_document.assume["ecs-tasks"].json
}

resource "aws_iam_role_policy" "execution" {
  role = aws_iam_role.execution.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = [for s in aws_secretsmanager_secret.gateway : s.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.gateway.arn}:*"
      },
    ]
  })
}

resource "aws_ecs_cluster" "main" {
  name = var.name
}

resource "aws_ecs_task_definition" "gateway" {
  family                   = "${var.name}-gateway"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn
  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }
  container_definitions = jsonencode([{
    name                   = "gateway"
    image                  = var.image
    essential              = true
    readonlyRootFilesystem = true
    stopTimeout            = 40
    portMappings = [
      { containerPort = 5684, protocol = "udp" },
      { containerPort = 9090, protocol = "tcp" },
    ]
    environment = [
      { name = "COAPS_LISTEN", value = "0.0.0.0:5684" },
      { name = "COAP_ADMIN_LISTEN", value = "0.0.0.0:9090" },
    ]
    # The version is part of the reference, so a new device or route starts new tasks.
    secrets = [for key, version in aws_secretsmanager_secret_version.gateway : {
      name      = "COAP_${upper(key)}"
      valueFrom = "${version.secret_arn}:::${version.version_id}"
    }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        awslogs-group         = aws_cloudwatch_log_group.gateway.name
        awslogs-region        = var.region
        awslogs-stream-prefix = "gateway"
      }
    }
  }])
}

resource "aws_ecs_service" "gateway" {
  name                               = "gateway"
  cluster                            = aws_ecs_cluster.main.id
  task_definition                    = aws_ecs_task_definition.gateway.arn
  desired_count                      = var.instances
  launch_type                        = "FARGATE"
  deployment_minimum_healthy_percent = 100
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  network_configuration {
    subnets          = aws_subnet.public[*].id
    security_groups  = [aws_security_group.gateway.id]
    assign_public_ip = true # Reaches HTTPS without a NAT gateway.
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.gateway.arn
    container_name   = "gateway"
    container_port   = 5684
  }
  depends_on = [aws_lb_listener.udp, aws_iam_role_policy.execution]
}

resource "aws_cloudwatch_metric_alarm" "unhealthy" {
  alarm_name          = "${var.name}-gateway-unhealthy"
  alarm_description   = "Fewer healthy gateway tasks than requested."
  namespace           = "AWS/NetworkELB"
  metric_name         = "HealthyHostCount"
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 5
  comparison_operator = "LessThanThreshold"
  threshold           = var.instances
  treat_missing_data  = "breaching"
  alarm_actions       = var.alarm_topic_arn == null ? [] : [var.alarm_topic_arn]
  dimensions = {
    LoadBalancer = aws_lb.udp.arn_suffix
    TargetGroup  = aws_lb_target_group.gateway.arn_suffix
  }
}

# Function

data "archive_file" "function" {
  count       = local.create_function ? 1 : 0
  type        = "zip"
  source_dir  = "${path.module}/../function/dist/aws"
  output_path = "${path.module}/.terraform/function.zip"
}

resource "aws_iam_role" "function" {
  count              = local.create_function ? 1 : 0
  name_prefix        = "${var.name}-function-"
  assume_role_policy = data.aws_iam_policy_document.assume["lambda"].json
}

resource "aws_iam_role_policy_attachment" "function" {
  count      = local.create_function ? 1 : 0
  role       = aws_iam_role.function[0].name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_lambda_function" "coap" {
  count            = local.create_function ? 1 : 0
  function_name    = "${var.name}-function"
  role             = aws_iam_role.function[0].arn
  runtime          = "nodejs22.x"
  architectures    = ["arm64"]
  handler          = "index.handler"
  memory_size      = 256
  timeout          = 30
  filename         = data.archive_file.function[0].output_path
  source_code_hash = data.archive_file.function[0].output_base64sha256
  environment {
    variables = { COAP_TOKEN = random_password.token.result }
  }
}

resource "aws_lambda_function_url" "coap" {
  count              = local.create_function ? 1 : 0
  function_name      = aws_lambda_function.coap[0].function_name
  authorization_type = "NONE" # COAP_TOKEN protects it.
}

# Function URLs made after October 2025 need both permissions.
resource "aws_lambda_permission" "url" {
  count                  = local.create_function ? 1 : 0
  function_name          = aws_lambda_function.coap[0].function_name
  action                 = "lambda:InvokeFunctionUrl"
  principal              = "*"
  function_url_auth_type = "NONE"
}

resource "aws_lambda_permission" "invoke" {
  count                    = local.create_function ? 1 : 0
  function_name            = aws_lambda_function.coap[0].function_name
  action                   = "lambda:InvokeFunction"
  principal                = "*"
  invoked_via_function_url = true
}

locals {
  own_function_url = one(aws_lambda_function_url.coap[*].function_url)
}

output "endpoint" {
  value = "coaps://${aws_lb.udp.dns_name}"
}
