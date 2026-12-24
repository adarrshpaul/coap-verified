# device --DTLS/UDP--> passthrough load balancer --> coap-gateway on VMs --HTTPS--> function

terraform {
  required_version = ">= 1.9"
  required_providers {
    google  = { source = "hashicorp/google", version = "~> 7.0" }
    random  = { source = "hashicorp/random", version = "~> 3.7" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
}

variable "project" {
  type = string
}

variable "region" {
  type = string
}

variable "instances" {
  description = "Gateway VMs, in different zones."
  type        = number
  default     = 2
  validation {
    condition     = var.instances >= 1 && var.instances <= 9
    error_message = "The network has 12 addresses, and an update needs 3 more VMs for a short time."
  }
}

variable "allowed_cidrs" {
  description = "Networks that devices connect from."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

provider "google" {
  project = var.project
  region  = var.region
}

resource "google_project_service" "api" {
  for_each = toset([
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "cloudfunctions.googleapis.com",
    "compute.googleapis.com",
    "run.googleapis.com",
    "firestore.googleapis.com",
    "secretmanager.googleapis.com",
  ])
  service            = each.key
  disable_on_destroy = false
}

# Network. Cloud Run and Cloud Functions do not accept UDP, so the gateway runs on small VMs.

resource "google_compute_network" "main" {
  name                    = var.name
  auto_create_subnetworks = false
  depends_on              = [google_project_service.api]
}

resource "google_compute_subnetwork" "main" {
  name    = var.name
  network = google_compute_network.main.id
  # Only gateways are here. A gateway looks for the others at all 12 addresses that VMs can have.
  ip_cidr_range = "10.30.0.0/28"
}

locals {
  peers = join(",", [for i in range(2, 14) : "${cidrhost("10.30.0.0/28", i)}:5685"])
}

resource "google_compute_firewall" "cluster" {
  name          = "${var.name}-cluster"
  network       = google_compute_network.main.id
  source_ranges = [google_compute_subnetwork.main.ip_cidr_range]
  allow {
    protocol = "udp"
    ports    = ["5685"]
  }
}

resource "google_compute_firewall" "coaps" {
  name          = "${var.name}-coaps"
  network       = google_compute_network.main.id
  source_ranges = var.allowed_cidrs
  allow {
    protocol = "udp"
    ports    = ["5684"]
  }
}

resource "google_compute_firewall" "health" {
  name    = "${var.name}-health"
  network = google_compute_network.main.id
  # The health check systems of Google Cloud.
  source_ranges = ["35.191.0.0/16", "130.211.0.0/22", "209.85.152.0/22", "209.85.204.0/22"]
  allow {
    protocol = "tcp"
    ports    = ["9090"]
  }
}

resource "google_compute_address" "coaps" {
  name       = var.name
  depends_on = [google_project_service.api]
}

resource "google_compute_region_health_check" "ready" {
  name                = "${var.name}-ready"
  check_interval_sec  = 10
  unhealthy_threshold = 3
  http_health_check {
    port         = 9090
    request_path = "/readyz"
  }
  depends_on = [google_project_service.api]
}

resource "google_compute_health_check" "alive" {
  name                = "${var.name}-alive"
  check_interval_sec  = 30
  unhealthy_threshold = 3
  http_health_check {
    port         = 9090
    request_path = "/healthz"
  }
  depends_on = [google_project_service.api]
}

resource "google_compute_region_backend_service" "coaps" {
  name                  = var.name
  protocol              = "UDP"
  load_balancing_scheme = "EXTERNAL"
  # A DTLS session lives in one VM. Other VMs send its packets there, but only if the device uses
  # connection IDs. So a device should reach the same VM.
  session_affinity                = "CLIENT_IP"
  health_checks                   = [google_compute_region_health_check.ready.id]
  connection_draining_timeout_sec = 30
  backend {
    group          = google_compute_region_instance_group_manager.gateway.instance_group
    balancing_mode = "CONNECTION"
  }
}

resource "google_compute_forwarding_rule" "coaps" {
  name                  = var.name
  ip_address            = google_compute_address.coaps.address
  ip_protocol           = "UDP"
  port_range            = "5684"
  load_balancing_scheme = "EXTERNAL"
  backend_service       = google_compute_region_backend_service.coaps.id
}

# Secrets

resource "random_bytes" "cluster" {
  length = 32
}

locals {
  secrets = {
    devices = local.devices
    routes  = local.routes
    cluster = random_bytes.cluster.hex
  }
}

resource "google_secret_manager_secret" "gateway" {
  for_each  = toset(["devices", "routes", "cluster"])
  secret_id = "${var.name}-${each.key}"
  replication {
    auto {}
  }
  depends_on = [google_project_service.api]
}

resource "google_secret_manager_secret_version" "gateway" {
  for_each    = google_secret_manager_secret.gateway
  secret      = each.value.id
  secret_data = local.secrets[each.key]
}

resource "google_service_account" "gateway" {
  account_id = "${var.name}-gateway"
}

resource "google_secret_manager_secret_iam_member" "gateway" {
  for_each  = google_secret_manager_secret.gateway
  secret_id = each.value.id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.gateway.member
}

resource "google_project_iam_member" "logs" {
  project = var.project
  role    = "roles/logging.logWriter"
  member  = google_service_account.gateway.member
}

# Gateway

data "google_compute_image" "cos" {
  family  = "cos-stable"
  project = "cos-cloud"
}

resource "google_compute_instance_template" "gateway" {
  name_prefix  = "${var.name}-gateway-"
  machine_type = "e2-small"
  disk {
    source_image = data.google_compute_image.cos.self_link
    boot         = true
  }
  network_interface {
    subnetwork = google_compute_subnetwork.main.id
    access_config {} # Reaches HTTPS without Cloud NAT.
  }
  service_account {
    email  = google_service_account.gateway.email
    scopes = ["cloud-platform"]
  }
  shielded_instance_config {
    enable_secure_boot = true
  }
  metadata = {
    google-logging-enabled = "true"
    user-data = templatefile("${path.module}/cloud-init.yaml", {
      script = file("${path.module}/gateway.sh")
      image  = var.image
      # Replies must come from the address of the load balancer, so the gateway binds to it.
      listen  = "${google_compute_address.coaps.address}:5684"
      devices = google_secret_manager_secret.gateway["devices"].id
      # With the version number, new routes replace the VMs. New devices do not need that.
      routes  = google_secret_manager_secret_version.gateway["routes"].name
      cluster = google_secret_manager_secret_version.gateway["cluster"].name
      peers   = local.peers
    })
  }
  lifecycle {
    create_before_destroy = true
  }
}

resource "google_compute_region_instance_group_manager" "gateway" {
  name               = "${var.name}-gateway"
  base_instance_name = "${var.name}-gateway"
  target_size        = var.instances
  version {
    instance_template = google_compute_instance_template.gateway.id
  }
  auto_healing_policies {
    health_check      = google_compute_health_check.alive.id
    initial_delay_sec = 180
  }
  update_policy {
    type                         = "PROACTIVE"
    minimal_action               = "REPLACE"
    instance_redistribution_type = "PROACTIVE"
    max_surge_fixed              = 3
    max_unavailable_fixed        = 0
  }
  depends_on = [google_secret_manager_secret_iam_member.gateway]
}

# Function

data "archive_file" "function" {
  count       = local.create_function ? 1 : 0
  type        = "zip"
  source_dir  = "${path.module}/../function/dist/gcp"
  output_path = "${path.module}/.terraform/function.zip"
}

resource "google_storage_bucket" "source" {
  count                       = local.create_function ? 1 : 0
  name                        = "${var.project}-${var.name}-source"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
}

resource "google_storage_bucket_object" "source" {
  count  = local.create_function ? 1 : 0
  name   = "${data.archive_file.function[0].output_sha256}.zip"
  bucket = google_storage_bucket.source[0].name
  source = data.archive_file.function[0].output_path
}

resource "google_secret_manager_secret" "token" {
  count     = local.create_function ? 1 : 0
  secret_id = "${var.name}-token"
  replication {
    auto {}
  }
  depends_on = [google_project_service.api]
}

resource "google_secret_manager_secret_version" "token" {
  count       = local.create_function ? 1 : 0
  secret      = google_secret_manager_secret.token[0].id
  secret_data = random_password.token.result
}

resource "google_service_account" "function" {
  count      = local.create_function ? 1 : 0
  account_id = "${var.name}-function"
}

resource "google_secret_manager_secret_iam_member" "token" {
  count     = local.create_function ? 1 : 0
  secret_id = google_secret_manager_secret.token[0].id
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.function[0].member
}

# One document for each device key, and one for its sequence numbers. No backups and no expiry, see var.oscore.
resource "google_firestore_database" "oscore" {
  count       = local.oscore ? 1 : 0
  name        = "${var.name}-oscore"
  location_id = var.region
  type        = "FIRESTORE_NATIVE"
  # So that tofu destroy leaves nothing.
  deletion_policy = "DELETE"
  depends_on      = [google_project_service.api]
}

resource "google_firestore_document" "key" {
  for_each    = local.oscore_ids
  database    = google_firestore_database.oscore[0].name
  collection  = "coap"
  document_id = "key-${each.value}"
  fields = jsonencode({
    name   = { stringValue = each.key }
    secret = { stringValue = random_bytes.oscore[each.key].hex }
  })
}

resource "google_project_iam_member" "oscore" {
  count   = local.oscore ? 1 : 0
  project = var.project
  role    = "roles/datastore.user"
  member  = google_service_account.function[0].member
}

resource "google_cloudfunctions2_function" "coap" {
  count    = local.create_function ? 1 : 0
  name     = "${var.name}-function"
  location = var.region
  build_config {
    runtime     = "nodejs22"
    entry_point = "coap"
    source {
      storage_source {
        bucket = google_storage_bucket.source[0].name
        object = google_storage_bucket_object.source[0].name
      }
    }
  }
  service_config {
    available_memory      = "256M"
    timeout_seconds       = 30
    environment_variables = local.oscore ? { COAP_DATABASE = google_firestore_database.oscore[0].name } : {}
    service_account_email = google_service_account.function[0].email
    secret_environment_variables {
      key        = "COAP_TOKEN"
      project_id = var.project
      secret     = google_secret_manager_secret.token[0].secret_id
      version    = google_secret_manager_secret_version.token[0].version
    }
  }
  depends_on = [google_project_service.api, google_secret_manager_secret_iam_member.token]
}

# COAP_TOKEN protects it.
resource "google_cloud_run_service_iam_member" "public" {
  count    = local.create_function ? 1 : 0
  location = var.region
  service  = google_cloudfunctions2_function.coap[0].service_config[0].service
  role     = "roles/run.invoker"
  member   = "allUsers"
}

locals {
  own_function_url = one(google_cloudfunctions2_function.coap[*].service_config[0].uri)
}

output "endpoint" {
  value = "coaps://${google_compute_address.coaps.address}"
}

locals {
  # Changes when the table for OSCORE is a different one. See random_bytes.oscore.
  oscore_store = "${var.project}/${var.region}/${var.name}"
}
