# Migracje bazy jako jednorazowe zadanie w Azure Container Instances.
#
# Baza jest dostepna tylko z sieci prywatnej, wiec migracji nie da sie uruchomic
# z komputera. Zadanie dziala w podsieci snet-jobs, z konta administratora bazy:
#   1. flask bootstrap-db  - tworzy/aktualizuje konto bsiaw_app (najmniejsze uprawnienia),
#   2. flask db upgrade    - migracje Alembic.
# Aplikacja na maszynach laczy sie juz tylko kontem bsiaw_app i nie zna hasla
# administratora. Zadanie uruchamia sie ponownie po zmianie app_image_tag.

resource "azurerm_container_group" "migrate" {
  count               = local.running ? 1 : 0
  name                = "aci-migrate-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  os_type             = "Linux"
  ip_address_type     = "Private"
  subnet_ids          = [azurerm_subnet.jobs.id]
  restart_policy      = "Never"
  tags                = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.jobs.id]
  }

  image_registry_credential {
    server                    = azurerm_container_registry.main.login_server
    user_assigned_identity_id = azurerm_user_assigned_identity.jobs.id
  }

  container {
    name     = "migrate"
    image    = local.image
    cpu      = 0.5
    memory   = 1
    commands = ["sh", "-c", "flask bootstrap-db && flask db upgrade"]

    ports {
      port     = 8000
      protocol = "TCP"
    }

    environment_variables = {
      FLASK_APP      = "wsgi"
      DB_HOST        = azurerm_postgresql_flexible_server.main.fqdn
      DB_PORT        = "5432"
      DB_NAME        = azurerm_postgresql_flexible_server_database.app.name
      DB_USER        = azurerm_postgresql_flexible_server.main.administrator_login
      DB_SSLMODE     = "verify-full"
      DB_SSLROOTCERT = "/etc/ssl/certs/ca-certificates.crt"
      APP_DB_USER    = "bsiaw_app"
    }

    secure_environment_variables = {
      DB_PASSWORD     = random_password.db_admin.result
      APP_DB_PASSWORD = random_password.db_app.result
      SECRET_KEY      = random_id.secret_key.hex
      TWO_FACTOR_KEY  = local.app_secret_values["app-two-factor-key"]
      PASSWORD_PEPPER = local.app_secret_values["app-password-pepper"]
    }
  }

  diagnostics {
    log_analytics {
      workspace_id  = azurerm_log_analytics_workspace.main.workspace_id
      workspace_key = azurerm_log_analytics_workspace.main.primary_shared_key
    }
  }

  depends_on = [
    azurerm_subnet_nat_gateway_association.jobs,
    azurerm_subnet_network_security_group_association.jobs,
    azurerm_postgresql_flexible_server_configuration.settings,
    time_sleep.identity_rbac,
  ]

  lifecycle {
    replace_triggered_by = [terraform_data.app_release]
  }
}
