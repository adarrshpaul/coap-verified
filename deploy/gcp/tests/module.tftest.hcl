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

run "gateways_find_each_other" {
  assert {
    condition     = strcontains(google_compute_instance_template.gateway.metadata["user-data"], "PEERS=10.30.0.2:5685,10.30.0.3:5685,") && strcontains(google_compute_instance_template.gateway.metadata["user-data"], "10.30.0.13:5685\n")
    error_message = "the list must have all addresses that a VM can get"
  }
  assert {
    condition     = !strcontains(google_compute_instance_template.gateway.metadata["user-data"], random_bytes.cluster.hex)
    error_message = "the cluster key is a secret"
  }
  assert {
    condition     = length(google_firestore_database.oscore) == 0
    error_message = "the database is only for OSCORE"
  }
}

run "too_many_gateways" {
  command = plan
  variables {
    instances = 10
  }
  expect_failures = [var.instances]
}

run "oscore" {
  variables {
    oscore = true
  }
  assert {
    condition     = jsondecode(google_firestore_document.key["sensor-1"].fields).secret.stringValue == output.oscore_keys["sensor-1"].secret
    error_message = "the function needs the key of the device"
  }
  assert {
    condition     = google_cloudfunctions2_function.coap[0].service_config[0].environment_variables["COAP_DATABASE"] == "coap-oscore"
    error_message = "the function needs the database"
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
    condition     = length(google_cloudfunctions2_function.coap) == 0 && length(google_storage_bucket.source) == 0
    error_message = "no function is necessary here"
  }
}
