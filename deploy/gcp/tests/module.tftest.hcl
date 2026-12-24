# Run with: tofu test. The Google Cloud API is a mock, so this needs no account.
mock_provider "google" {
  mock_resource "google_service_account" {
    defaults = { member = "serviceAccount:m@p.iam.gserviceaccount.com", email = "m@p.iam.gserviceaccount.com" }
  }
  mock_resource "google_compute_address" {
    defaults = { address = "203.0.113.7" }
  }
  mock_resource "google_cloudfunctions2_function" {
    defaults = { service_config = { uri = "https://own.example" } }
  }
}

variables {
  project = "p"
  region  = "europe-west1"
  image   = "example/coap-gateway:1"
  devices = ["sensor-1"]
}

run "own_function" {
  assert {
    condition     = strcontains(google_compute_instance_template.gateway.metadata["user-data"], "LISTEN=203.0.113.7:5684")
    error_message = "the gateway must bind to the load balancer address"
  }
  assert {
    condition     = yamldecode(google_compute_instance_template.gateway.metadata["user-data"]).write_files[0].content == file("gateway.sh")
    error_message = "cloud-init changed the script"
  }
  assert {
    condition     = !strcontains(google_compute_instance_template.gateway.metadata["user-data"], random_bytes.key["sensor-1"].hex) && !strcontains(google_compute_instance_template.gateway.metadata["user-data"], random_password.token.result)
    error_message = "the VM metadata must not contain secrets"
  }
  assert {
    condition     = google_compute_region_backend_service.coaps.session_affinity == "CLIENT_IP"
    error_message = "a DTLS session needs the same VM"
  }
}

run "function_on_another_cloud" {
  variables {
    function_url   = "https://coap-function.example.workers.dev/"
    function_token = "t"
  }
  assert {
    condition     = length(google_cloudfunctions2_function.coap) == 0 && length(google_storage_bucket.source) == 0
    error_message = "no function is necessary here"
  }
}
