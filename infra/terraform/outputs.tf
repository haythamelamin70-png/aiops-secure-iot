output "public_ip" {
  value = oci_core_instance.app.public_ip
}

output "dashboard_url" {
  value = var.site_address == ":80" ? "http://${oci_core_instance.app.public_ip}" : "https://${var.site_address}"
}

output "image_registry" {
  description = "Set as the GitHub secret OCIR_REGISTRY."
  value       = local.registry
}

output "admin_token" {
  description = "Dashboard / provisioning admin token. Read with: terraform output -raw admin_token"
  value       = random_password.admin_token.result
  sensitive   = true
}
