# Azure Database for PostgreSQL Flexible Server
#
# - tylko w prywatnej podsieci snet-db, bez publicznego adresu,
# - polaczenia wylacznie szyfrowane (TLS 1.2+),
# - dane i kopie zapasowe szyfrowane at rest (AES-256, klucze zarzadzane przez Azure),
# - kopie zapasowe automatyczne: pelna kopia codziennie + ciagla archiwizacja WAL,
#   co pozwala przywrocic baze do dowolnej chwili z okresu retencji (Point-in-Time Restore).

resource "azurerm_postgresql_flexible_server" "main" {
  name                = "psql-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  version             = var.postgres_version
  sku_name            = var.postgres_sku

  storage_mb        = 32768
  storage_tier      = "P4"
  auto_grow_enabled = false

  delegated_subnet_id           = azurerm_subnet.db.id
  private_dns_zone_id           = azurerm_private_dns_zone.postgres.id
  public_network_access_enabled = false

  administrator_login    = "bsiawadmin"
  administrator_password = random_password.db_admin.result

  authentication {
    password_auth_enabled         = true
    active_directory_auth_enabled = false
  }

  backup_retention_days = var.backup_retention_days
  # Kopia w regionie sparowanym (Sweden South) nie jest dostepna dla subskrypcji
  # studenckiej; kopie sa przechowywane w magazynie strefowo/lokalnie redundantnym.
  geo_redundant_backup_enabled = false

  tags       = local.tags
  depends_on = [azurerm_private_dns_zone_virtual_network_link.postgres]

  lifecycle {
    # Azure sam wybiera strefe dostepnosci; nie przenosimy serwera przy kolejnych apply.
    ignore_changes = [zone]
  }
}

resource "azurerm_postgresql_flexible_server_database" "app" {
  name      = "bsiaw"
  server_id = azurerm_postgresql_flexible_server.main.id
  charset   = "UTF8"
  collation = "en_US.utf8"
}

locals {
  postgres_settings = {
    require_secure_transport     = "on" # polaczenia bez TLS sa odrzucane
    ssl_min_protocol_version     = "TLSv1.2"
    log_connections              = "on"
    log_disconnections           = "on"
    "connection_throttle.enable" = "on" # spowalnia zgadywanie hasel
  }
}

resource "azurerm_postgresql_flexible_server_configuration" "settings" {
  for_each  = local.postgres_settings
  name      = each.key
  server_id = azurerm_postgresql_flexible_server.main.id
  value     = each.value
}
