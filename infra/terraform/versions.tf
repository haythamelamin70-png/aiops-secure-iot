terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = {
      source  = "oracle/oci"
      version = ">= 6.0"
    }
    random = {
      source  = "hashicorp/random"
      version = ">= 3.6"
    }
  }
}

# Auth: API signing key (~/.oci/config profile) - see "Deploy to Oracle Cloud (OCI)" in README.md.
provider "oci" {
  region              = var.region
  config_file_profile = var.oci_profile
}
