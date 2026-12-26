variable "region" {
  description = "OCI region identifier, e.g. uk-london-1, us-ashburn-1, me-dubai-1."
  type        = string
}

variable "oci_profile" {
  description = "Profile in ~/.oci/config used for authentication."
  type        = string
  default     = "DEFAULT"
}

variable "compartment_ocid" {
  description = "Compartment that will hold every resource."
  type        = string
}

variable "project_name" {
  type    = string
  default = "aiops-iot"
}

variable "ssh_public_key" {
  description = "SSH public key (contents) allowed to log in as 'ubuntu'. GitHub Actions deploys with the matching private key."
  type        = string
}

variable "admin_cidr" {
  description = "CIDR allowed to SSH to the instance. Use your IP/32 or a trusted deployment runner network."
  type        = string
  validation {
    condition     = can(cidrnetmask(var.admin_cidr)) && var.admin_cidr != "0.0.0.0/0"
    error_message = "Provide a restricted IPv4 CIDR for SSH (for example, your public address /32)."
  }
}

variable "instance_shape" {
  description = "VM.Standard.A1.Flex (Arm, Always Free eligible) or VM.Standard.E4.Flex / E5.Flex (x86)."
  type        = string
  default     = "VM.Standard.A1.Flex"
}

variable "instance_ocpus" {
  type    = number
  default = 2
}

variable "instance_memory_gbs" {
  type    = number
  default = 12
}

variable "boot_volume_gbs" {
  type    = number
  default = 60
}

variable "image_tag" {
  description = "Container image tag deployed on first boot (GitHub Actions later deploys each commit SHA)."
  type        = string
  default     = "latest"
}

variable "ocir_username" {
  description = "OCIR login: '<tenancy-namespace>/<username>' (or '<namespace>/oracleidentitycloudservice/<email>' for IDCS users)."
  type        = string
}

variable "ocir_auth_token" {
  description = "OCI auth token for OCIR (User settings -> Auth tokens)."
  type        = string
  sensitive   = true
}

variable "anthropic_api_key" {
  description = "Optional. Enables the LLM-driven CrewAI agents; without it the rule-based agents run."
  type        = string
  default     = ""
  sensitive   = true
}

variable "site_address" {
  description = "':80' for plain HTTP on the public IP, or a DNS name pointing at the instance for automatic HTTPS."
  type        = string
  default     = ":80"
}

variable "enable_demo_simulator" {
  description = "Run the sensor simulator continuously on the VM so the dashboard always has live data."
  type        = bool
  default     = true
}
