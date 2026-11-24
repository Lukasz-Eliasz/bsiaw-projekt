data "azurerm_client_config" "current" {}

# Krotki losowy sufiks: nazwy Key Vault, ACR, bazy i adresu DNS musza byc
# unikalne w calym Azure.
resource "random_string" "suffix" {
  length  = 5
  upper   = false
  special = false
}

locals {
  running = var.app_running
  suffix  = random_string.suffix.result
  name    = "${var.project}-${local.suffix}"

  dns_label    = local.name
  app_hostname = var.domain_name != null ? var.domain_name : "${local.dns_label}.${var.location}.cloudapp.azure.com"
  image        = "${azurerm_container_registry.main.login_server}/bsiaw:${var.app_image_tag}"

  tags = {
    project     = var.project
    environment = "lab"
    managed_by  = "terraform"
  }
}

resource "azurerm_resource_group" "main" {
  name     = "rg-${local.name}"
  location = var.location
  tags     = local.tags
}

# Zmiana tagu obrazu wymusza ponowne uruchomienie migracji (jobs.tf).
resource "terraform_data" "app_release" {
  input = var.app_image_tag
}
