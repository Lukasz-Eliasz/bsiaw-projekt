# Warstwa aplikacji: wewnetrzny Load Balancer (L4) i Scale Set maszyn z Dockerem.
# Istnieje tylko przy app_running = true.

# --- Load Balancer warstwy 4 -------------------------------------------------
# Wewnetrzny (bez publicznego IP): rozdziela polaczenia TCP od Application Gateway
# miedzy maszyny i wycofuje z puli te, ktore nie odpowiadaja na /health.

resource "azurerm_lb" "app" {
  count               = local.running ? 1 : 0
  name                = "lbi-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "Standard"
  tags                = local.tags

  frontend_ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.app.id
    private_ip_address_allocation = "Static"
    private_ip_address            = local.lb_ip
  }
}

resource "azurerm_lb_backend_address_pool" "app" {
  count           = local.running ? 1 : 0
  name            = "app-vms"
  loadbalancer_id = azurerm_lb.app[0].id
}

resource "azurerm_lb_probe" "app" {
  count               = local.running ? 1 : 0
  name                = "health"
  loadbalancer_id     = azurerm_lb.app[0].id
  protocol            = "Http"
  port                = 8000
  request_path        = "/health"
  interval_in_seconds = 5
  probe_threshold     = 2
}

resource "azurerm_lb_rule" "app" {
  count                          = local.running ? 1 : 0
  name                           = "tcp-8000"
  loadbalancer_id                = azurerm_lb.app[0].id
  protocol                       = "Tcp"
  frontend_port                  = 8000
  backend_port                   = 8000
  frontend_ip_configuration_name = "internal"
  backend_address_pool_ids       = [azurerm_lb_backend_address_pool.app[0].id]
  probe_id                       = azurerm_lb_probe.app[0].id
  idle_timeout_in_minutes        = 4
  tcp_reset_enabled              = true
}

# --- Maszyny z aplikacja (Virtual Machine Scale Set, tryb Flexible) ------------
# Kazda maszyna przy starcie pobiera sekrety z Key Vault i obraz z ACR swoja
# tozsamoscia zarzadzana, po czym uruchamia kontener aplikacji (templates/cloud-init.yaml).

locals {
  # Ustawienia aplikacji, ktore nie sa tajne. Sekrety dochodza na maszynie z Key Vault.
  app_settings = {
    FLASK_APP             = "wsgi"
    DB_HOST               = azurerm_postgresql_flexible_server.main.fqdn
    DB_PORT               = "5432"
    DB_NAME               = azurerm_postgresql_flexible_server_database.app.name
    DB_USER               = "bsiaw_app"
    DB_SSLMODE            = "verify-full"
    DB_SSLROOTCERT        = "/etc/ssl/certs/ca-certificates.crt"
    APP_BASE_URL          = "https://${local.app_hostname}"
    SESSION_COOKIE_SECURE = "true"
    WEB_CONCURRENCY       = "2"
    SMTP_HOST             = var.smtp_host
    SMTP_PORT             = "587"
    SMTP_USER             = var.smtp_user
    MAIL_FROM             = var.mail_from
  }

  # Zmienna srodowiskowa aplikacji => nazwa sekretu w Key Vault.
  app_secret_env = merge(
    {
      SECRET_KEY                            = "app-secret-key"
      TWO_FACTOR_KEY                        = "app-two-factor-key"
      PASSWORD_PEPPER                       = "app-password-pepper"
      DB_PASSWORD                           = "db-app-password"
      APPLICATIONINSIGHTS_CONNECTION_STRING = "appinsights-connection"
    },
    local.smtp_enabled ? { SMTP_PASSWORD = "smtp-password" } : {}
  )

  cloud_init = templatefile("${path.module}/templates/cloud-init.yaml", {
    acr_server         = azurerm_container_registry.main.login_server
    image              = local.image
    key_vault_name     = azurerm_key_vault.main.name
    identity_client_id = azurerm_user_assigned_identity.app.client_id
    tenant_id          = data.azurerm_client_config.current.tenant_id
    app_settings       = local.app_settings
    app_secret_env     = local.app_secret_env
  })
}

resource "azurerm_orchestrated_virtual_machine_scale_set" "app" {
  count                       = local.running ? 1 : 0
  name                        = "vmss-app-${local.name}"
  location                    = azurerm_resource_group.main.location
  resource_group_name         = azurerm_resource_group.main.name
  sku_name                    = var.vm_size
  instances                   = var.vm_instances
  platform_fault_domain_count = 1
  encryption_at_host_enabled  = var.encryption_at_host
  tags                        = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.app.id]
  }

  os_profile {
    custom_data = base64encode(local.cloud_init)

    linux_configuration {
      computer_name_prefix = "app"
      admin_username       = "azureuser"
      # Tylko klucze SSH, logowanie haslem wylaczone.
      disable_password_authentication = true

      admin_ssh_key {
        username   = "azureuser"
        public_key = var.ssh_public_key
      }
    }
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = "latest"
  }

  os_disk {
    storage_account_type = "StandardSSD_LRS"
    caching              = "ReadWrite"
    disk_size_gb         = 30
  }

  # Bez publicznego adresu IP: z Internetu nie da sie polaczyc z maszyna bezposrednio.
  network_interface {
    name    = "nic"
    primary = true

    ip_configuration {
      name                                   = "internal"
      primary                                = true
      subnet_id                              = azurerm_subnet.app.id
      load_balancer_backend_address_pool_ids = [azurerm_lb_backend_address_pool.app[0].id]
    }
  }

  boot_diagnostics {}

  # Agent Azure Monitor: metryki CPU/RAM/dysku i logi systemowe do Log Analytics.
  extension {
    name                               = "AzureMonitorLinuxAgent"
    publisher                          = "Microsoft.Azure.Monitor"
    type                               = "AzureMonitorLinuxAgent"
    type_handler_version               = "1.0"
    auto_upgrade_minor_version_enabled = true
    settings = jsonencode({
      authentication = {
        managedIdentity = {
          "identifier-name"  = "mi_res_id"
          "identifier-value" = azurerm_user_assigned_identity.app.id
        }
      }
    })
  }

  depends_on = [
    azurerm_subnet_nat_gateway_association.app,
    azurerm_lb_rule.app,
    time_sleep.identity_rbac,
    azurerm_container_group.migrate,
  ]
}

# --- Autoskalowanie (Scale Out/In) -------------------------------------------

resource "azurerm_monitor_autoscale_setting" "app" {
  count               = local.running ? 1 : 0
  name                = "autoscale-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  target_resource_id  = azurerm_orchestrated_virtual_machine_scale_set.app[0].id
  tags                = local.tags

  profile {
    name = "cpu"

    capacity {
      default = var.vm_instances
      minimum = var.vm_instances
      maximum = var.vm_max_instances
    }

    # Dodaj maszyne, gdy sredni procesor > 70% przez 5 minut.
    rule {
      metric_trigger {
        metric_name        = "Percentage CPU"
        metric_resource_id = azurerm_orchestrated_virtual_machine_scale_set.app[0].id
        time_grain         = "PT1M"
        statistic          = "Average"
        time_window        = "PT5M"
        time_aggregation   = "Average"
        operator           = "GreaterThan"
        threshold          = 70
      }
      scale_action {
        direction = "Increase"
        type      = "ChangeCount"
        value     = "1"
        cooldown  = "PT5M"
      }
    }

    # Usun maszyne, gdy sredni procesor < 25% przez 10 minut.
    rule {
      metric_trigger {
        metric_name        = "Percentage CPU"
        metric_resource_id = azurerm_orchestrated_virtual_machine_scale_set.app[0].id
        time_grain         = "PT1M"
        statistic          = "Average"
        time_window        = "PT10M"
        time_aggregation   = "Average"
        operator           = "LessThan"
        threshold          = 25
      }
      scale_action {
        direction = "Decrease"
        type      = "ChangeCount"
        value     = "1"
        cooldown  = "PT10M"
      }
    }
  }

  notification {
    email {
      custom_emails = [var.alert_email]
    }
  }
}

# --- Bastion Developer: SSH do maszyn przez przegladarke, bez publicznych IP ---
# Darmowy wariant Bastionu. Laczy sie z jedna maszyna naraz, przez portal Azure.

resource "azurerm_bastion_host" "dev" {
  name                = "bas-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "Developer"
  virtual_network_id  = azurerm_virtual_network.main.id
  tags                = local.tags
}
