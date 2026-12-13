output "app_url" {
  description = "Adres aplikacji (tylko HTTPS)."
  value       = "https://${local.app_hostname}"
}

output "app_public_ip" {
  value = local.running ? azurerm_public_ip.appgw[0].ip_address : "(wylaczone: app_running = false)"
}

output "resource_group" {
  value = azurerm_resource_group.main.name
}

output "acr_login_server" {
  description = "Adres rejestru: docker tag ... <acr>/bsiaw:<tag>"
  value       = azurerm_container_registry.main.login_server
}

output "acr_name" {
  value = azurerm_container_registry.main.name
}

output "key_vault_name" {
  value = azurerm_key_vault.main.name
}

output "postgres_fqdn" {
  description = "Adres bazy (rozwiazywany tylko wewnatrz sieci wirtualnej)."
  value       = azurerm_postgresql_flexible_server.main.fqdn
}

output "vmss_name" {
  value = local.running ? azurerm_orchestrated_virtual_machine_scale_set.app[0].name : null
}

# Tresc /etc/bsiaw/secrets.map (zmienna srodowiskowa => nazwa sekretu w Key Vault).
# Same nazwy, bez wartosci. srodowisko.sh wgrywa ja na dzialajace maszyny przy wdrozeniu,
# zeby nowa wersja aplikacji dostala tez sekrety dodane po utworzeniu maszyn.
output "app_secrets_map" {
  value = join("", [for env_name, secret_name in local.app_secret_env : "${env_name} ${secret_name}\n"])
}

output "outbound_ip" {
  description = "Adres, z ktorego maszyny wychodza do Internetu (NAT Gateway)."
  value       = local.running ? azurerm_public_ip.nat[0].ip_address : null
}

output "dns_name_servers" {
  description = "Serwery DNS strefy; wpisz je u rejestratora domeny."
  value       = var.domain_name != null ? azurerm_dns_zone.main[0].name_servers : null
}

# Aktualnie wdrozona wersja aplikacji. Skrypt srodowisko.sh czyta ja ze stanu, wiec
# wlaczenie srodowiska zawsze uzywa ostatnio wdrozonego obrazu.
output "app_image_tag" {
  value = var.app_image_tag
}
