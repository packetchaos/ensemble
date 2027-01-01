# navi Ensemble on one small Google Cloud server, for a test. Reachable only from the addresses you list, over HTTPS.
# Run by Google's Infrastructure Manager; gcp.sh beside this file does that for you. See README.md.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

variable "project_id" {
  type        = string
  description = "The Google Cloud project to build in."
}

variable "zone" {
  type        = string
  default     = "us-west1-a"
  description = "Where the server runs. us-west1 is Oregon."
}

variable "allowed_ips" {
  type        = list(string)
  description = "Who can open the console, for example [\"203.0.113.7/32\"]."
  validation {
    condition = length(var.allowed_ips) > 0 && alltrue([
      for a in var.allowed_ips : can(cidrhost(a, 0)) && can(regex("^[0-9.]+/(2[4-9]|3[0-2])$", a))
    ])
    error_message = "Each entry is an address followed by /32, for example 203.0.113.7/32. Opening it to everyone is not allowed."
  }
}

variable "machine_type" {
  type        = string
  default     = "e2-standard-2"
  description = "Server size. e2-standard-2 (2 vCPU, 8 GB) is enough for a test."
}

variable "disk_gib" {
  type        = number
  default     = 150
  description = "About three times the size navi.db will reach. It can grow later, never shrink."
  validation {
    condition     = var.disk_gib >= 40 && var.disk_gib <= 2000
    error_message = "Between 40 and 2000."
  }
}

variable "app_version" {
  type        = string
  default     = "main"
  description = "Branch, tag or commit of github.com/packetchaos/ensemble. 3.47.583 or newer."
  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._/-]*$", var.app_version))
    error_message = "A branch, tag or commit."
  }
}

locals {
  region = regex("^(.+)-[a-z]$", var.zone)[0]
  # these machines come with a local NVMe disk, attached by Google, and need its newer network card
  local_disk = can(regex("lssd", var.machine_type))
}

provider "google" {
  project = var.project_id
  region  = local.region
  zone    = var.zone
}

# ---- a private network: nothing gets in except the two rules below --------------------------------
resource "google_compute_network" "ensemble" {
  name                    = "ensemble"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "ensemble" {
  name          = "ensemble"
  network       = google_compute_network.ensemble.id
  region        = local.region
  ip_cidr_range = "10.20.0.0/26"
}

resource "google_compute_firewall" "https" {
  name          = "ensemble-https"
  description   = "The console, from the listed addresses only"
  network       = google_compute_network.ensemble.id
  direction     = "INGRESS"
  source_ranges = var.allowed_ips
  target_tags   = ["ensemble"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "terminal" {
  name          = "ensemble-terminal"
  description   = "SSH only through Google's Identity-Aware Proxy, which checks your Google sign-in first"
  network       = google_compute_network.ensemble.id
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["ensemble"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# ---- an address that stays the same when the server is stopped ------------------------------------
resource "google_compute_address" "ensemble" {
  name   = "ensemble"
  region = local.region
}

# ---- the server. No service account: nothing on it can act on your Google Cloud account -----------
resource "google_compute_instance" "ensemble" {
  name                      = "ensemble"
  zone                      = var.zone
  machine_type              = var.machine_type
  tags                      = ["ensemble"]
  allow_stopping_for_update = true

  boot_disk {
    auto_delete = true
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = var.disk_gib
      type  = "pd-balanced"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.ensemble.id
    nic_type   = local.local_disk ? "GVNIC" : null
    access_config {
      nat_ip = google_compute_address.ensemble.address
    }
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  metadata = {
    enable-oslogin          = "TRUE"
    block-project-ssh-keys  = "TRUE"
    serial-port-enable      = "FALSE"
    enable-guest-attributes = "TRUE" # how the server reports that setup finished
    ensemble-version        = var.app_version
    startup-script          = file("${path.module}/startup.sh")
  }

  # a newer Ubuntu image or startup script must never replace a server that holds data
  lifecycle {
    ignore_changes = [boot_disk[0].initialize_params, metadata, scratch_disk]
  }

  depends_on = [google_compute_firewall.terminal]
}

output "address" {
  value = google_compute_address.ensemble.address
}

output "console" {
  value = "https://${google_compute_address.ensemble.address}/"
}
