locals {
  name     = var.project_name
  registry = "${var.region}.ocir.io/${data.oci_objectstorage_namespace.ns.namespace}"
}

data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.compartment_ocid
}

data "oci_identity_availability_domains" "ads" {
  compartment_id = var.compartment_ocid
}

data "oci_core_images" "ubuntu" {
  compartment_id           = var.compartment_ocid
  operating_system         = "Canonical Ubuntu"
  operating_system_version = "24.04"
  shape                    = var.instance_shape
  sort_by                  = "TIMECREATED"
  sort_order               = "DESC"
}

# ----------------------------------------------------------------------------- secrets
resource "random_password" "postgres" {
  length  = 32
  special = false
}

resource "random_password" "admin_token" {
  length  = 40
  special = false
}

# ----------------------------------------------------------------------------- registry
resource "oci_artifacts_container_repository" "backend" {
  compartment_id = var.compartment_ocid
  display_name   = "aiops-backend"
  is_public      = false
}

resource "oci_artifacts_container_repository" "simulator" {
  compartment_id = var.compartment_ocid
  display_name   = "aiops-simulator"
  is_public      = false
}

# ----------------------------------------------------------------------------- network
resource "oci_core_vcn" "vcn" {
  compartment_id = var.compartment_ocid
  cidr_blocks    = ["10.20.0.0/16"]
  display_name   = "${local.name}-vcn"
  dns_label      = "aiopsvcn"
}

resource "oci_core_internet_gateway" "igw" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.vcn.id
  display_name   = "${local.name}-igw"
}

resource "oci_core_route_table" "public" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.vcn.id
  display_name   = "${local.name}-public-rt"
  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_internet_gateway.igw.id
  }
}

resource "oci_core_security_list" "public" {
  compartment_id = var.compartment_ocid
  vcn_id         = oci_core_vcn.vcn.id
  display_name   = "${local.name}-public-sl"

  egress_security_rules {
    destination = "0.0.0.0/0"
    protocol    = "all"
  }

  ingress_security_rules {
    description = "SSH (admin / CI deploy)"
    protocol    = "6"
    source      = var.admin_cidr
    tcp_options {
      min = 22
      max = 22
    }
  }

  dynamic "ingress_security_rules" {
    for_each = [80, 443]
    content {
      description = "Dashboard / device API"
      protocol    = "6"
      source      = "0.0.0.0/0"
      tcp_options {
        min = ingress_security_rules.value
        max = ingress_security_rules.value
      }
    }
  }
}

resource "oci_core_subnet" "public" {
  compartment_id    = var.compartment_ocid
  vcn_id            = oci_core_vcn.vcn.id
  cidr_block        = "10.20.1.0/24"
  display_name      = "${local.name}-public-subnet"
  dns_label         = "public"
  route_table_id    = oci_core_route_table.public.id
  security_list_ids = [oci_core_security_list.public.id]
}

# ----------------------------------------------------------------------------- compute
resource "oci_core_instance" "app" {
  compartment_id      = var.compartment_ocid
  availability_domain = data.oci_identity_availability_domains.ads.availability_domains[0].name
  display_name        = "${local.name}-vm"
  shape               = var.instance_shape

  dynamic "shape_config" {
    for_each = length(regexall("Flex$", var.instance_shape)) > 0 ? [1] : []
    content {
      ocpus         = var.instance_ocpus
      memory_in_gbs = var.instance_memory_gbs
    }
  }

  source_details {
    source_type             = "image"
    source_id               = data.oci_core_images.ubuntu.images[0].id
    boot_volume_size_in_gbs = var.boot_volume_gbs
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.public.id
    assign_public_ip = true
    hostname_label   = "aiops"
  }

  metadata = {
    ssh_authorized_keys = var.ssh_public_key
    user_data = base64encode(templatefile("${path.module}/cloud-init.yaml.tftpl", {
      compose_file = file("${path.module}/../../deploy/docker-compose.prod.yml")
      caddyfile    = file("${path.module}/../../deploy/Caddyfile")
      deploy_sh    = file("${path.module}/../../deploy/deploy.sh")
      backup_sh    = file("${path.module}/../../deploy/backup.sh")
      env_file = join("\n", [
        "IMAGE_REGISTRY=${local.registry}",
        "IMAGE_TAG=${var.image_tag}",
        "OCIR_USERNAME=${var.ocir_username}",
        "OCIR_TOKEN=${var.ocir_auth_token}",
        "POSTGRES_DB=aiops_iot",
        "POSTGRES_USER=aiops",
        "POSTGRES_PASSWORD=${random_password.postgres.result}",
        "ADMIN_TOKEN=${random_password.admin_token.result}",
        "ANTHROPIC_API_KEY=${var.anthropic_api_key}",
        "AGENT_MODE=auto",
        "AGENT_INTERVAL_SECONDS=300",
        "SITE_ADDRESS=${var.site_address}",
        "COMPOSE_PROFILES=${var.enable_demo_simulator ? "demo" : ""}",
      ])
    }))
  }

  # Secrets and bootstrap only apply on first boot; later releases go through deploy.sh.
  lifecycle {
    ignore_changes = [metadata, source_details[0].source_id]
  }
}
