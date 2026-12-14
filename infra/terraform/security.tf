# Tozsamosci, Key Vault (sekrety i certyfikat TLS) oraz Azure Container Registry.
#
# Kazdy element dostaje osobna tozsamosc zarzadzana i tylko te uprawnienia,
# ktorych potrzebuje (najmniejsze uprawnienia). Zadne haslo nie trafia do kodu
# ani do obrazu kontenera.

# --- Tozsamosci zarzadzane -------------------------------------------------

resource "azurerm_user_assigned_identity" "app" {
  name                = "id-app-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

resource "azurerm_user_assigned_identity" "appgw" {
  name                = "id-appgw-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

resource "azurerm_user_assigned_identity" "jobs" {
  name                = "id-jobs-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

# --- Key Vault -------------------------------------------------------------

resource "azurerm_key_vault" "main" {
  name                = "kv-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tenant_id           = data.azurerm_client_config.current.tenant_id
  sku_name            = "standard"

  # Dostep przez role Azure (RBAC), a nie przez zasady dostepu Key Vault.
  rbac_authorization_enabled = true
  soft_delete_retention_days = 7
  # Ochrona przed trwalym usunieciem uniemozliwilaby postawienie srodowiska
  # od nowa pod ta sama nazwa przez 7 dni; w laboratorium ja wylaczamy.
  purge_protection_enabled = false

  network_acls {
    default_action             = "Deny"
    bypass                     = "AzureServices"
    ip_rules                   = distinct(concat(var.admin_ip_cidrs, var.ci_ip_cidrs))
    virtual_network_subnet_ids = [azurerm_subnet.app.id, azurerm_subnet.appgw.id]
  }

  tags = local.tags
}

# Administrator projektu zarzadza sekretami. Tozsamosc GitHub Actions dostaje
# te sama role ze skryptu infra/scripts/github-bootstrap.sh (poza Terraformem,
# zeby workflow nie zarzadzal wlasnymi uprawnieniami).
resource "azurerm_role_assignment" "kv_admin_current" {
  scope                = azurerm_key_vault.main.id
  role_definition_name = "Key Vault Administrator"
  principal_id         = var.admin_object_id
}

# Nadanie roli w Azure dziala po chwili; bez tego pierwszy zapis sekretu
# konczy sie bledem 403.
resource "time_sleep" "kv_rbac" {
  depends_on      = [azurerm_role_assignment.kv_admin_current]
  create_duration = "60s"
}

# --- Sekrety aplikacji -----------------------------------------------------

resource "random_id" "secret_key" {
  byte_length = 32
}

# Klucz Fernet: 32 losowe bajty w base64 w wariancie URL-safe.
resource "random_bytes" "two_factor_key" {
  length = 32
}

# Pieprz hasel (app/security.py): klucz HMAC przed Argon2id. Nie moze sie zmienic
# ani zniknac, bo konta z pieprzem nie dalyby sie zalogowac (zostaje reset hasla);
# ze stanu Terraform nie jest usuwany (srodowisko.sh blokuje plan usuwajacy sekrety).
resource "random_password" "password_pepper" {
  length  = 64
  special = false
}

resource "random_password" "db_admin" {
  length  = 32
  special = false
}

resource "random_password" "db_app" {
  length  = 32
  special = false
}

locals {
  smtp_enabled = nonsensitive(var.smtp_password != "")

  app_secret_names = concat(
    ["app-secret-key", "app-two-factor-key", "app-password-pepper", "db-app-password", "appinsights-connection"],
    local.smtp_enabled ? ["smtp-password"] : []
  )

  app_secret_values = {
    "app-secret-key"         = random_id.secret_key.hex
    "app-two-factor-key"     = replace(replace(random_bytes.two_factor_key.base64, "+", "-"), "/", "_")
    "app-password-pepper"    = random_password.password_pepper.result
    "db-app-password"        = random_password.db_app.result
    "appinsights-connection" = azurerm_application_insights.main.connection_string
    "smtp-password"          = var.smtp_password
  }
}

resource "azurerm_key_vault_secret" "app" {
  for_each     = toset(local.app_secret_names)
  name         = each.key
  value        = local.app_secret_values[each.key]
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.kv_rbac]
}

# Haslo administratora bazy: aplikacja go nie dostaje, uzywa go tylko zadanie migracji.
resource "azurerm_key_vault_secret" "db_admin" {
  name         = "db-admin-password"
  value        = random_password.db_admin.result
  key_vault_id = azurerm_key_vault.main.id
  content_type = "text/plain"
  depends_on   = [time_sleep.kv_rbac]
}

# Maszyny z aplikacja moga czytac WYLACZNIE swoje sekrety (rola na poziomie
# pojedynczego sekretu, nie calego Key Vault).
resource "azurerm_role_assignment" "app_secrets" {
  for_each             = azurerm_key_vault_secret.app
  scope                = each.value.resource_versionless_id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

# --- Certyfikat TLS --------------------------------------------------------
# Samopodpisany certyfikat zapasowy: uzywany przy tls_certificate = "self-signed",
# np. zanim serwery DNS domeny wskaza na Azure. Zaufany certyfikat: certificate.tf.

resource "azurerm_key_vault_certificate" "tls" {
  name         = "tls-${replace(local.app_hostname, ".", "-")}"
  key_vault_id = azurerm_key_vault.main.id
  depends_on   = [time_sleep.kv_rbac]

  certificate_policy {
    issuer_parameters {
      name = "Self"
    }

    key_properties {
      exportable = true
      key_type   = "RSA"
      key_size   = 2048
      reuse_key  = false
    }

    secret_properties {
      content_type = "application/x-pkcs12"
    }

    x509_certificate_properties {
      subject            = "CN=${local.app_hostname}"
      validity_in_months = 12
      key_usage          = ["digitalSignature", "keyEncipherment"]
      extended_key_usage = ["1.3.6.1.5.5.7.3.1"] # serverAuth

      subject_alternative_names {
        dns_names = [local.app_hostname]
      }
    }

    # Key Vault sam odnawia certyfikat; Application Gateway pobiera nowa wersje.
    lifetime_action {
      action {
        action_type = "AutoRenew"
      }
      trigger {
        days_before_expiry = 30
      }
    }
  }
}

# Application Gateway moze czytac tylko certyfikaty TLS (oba, zeby przelaczenie
# self-signed <-> letsencrypt nie odbieralo bramie dostepu w trakcie zmiany).
resource "azurerm_role_assignment" "appgw_cert" {
  for_each = merge(
    { self-signed = azurerm_key_vault_certificate.tls.name },
    local.use_letsencrypt ? { letsencrypt = "tls-letsencrypt-${replace(var.domain_name, ".", "-")}" } : {}
  )
  scope                = "${azurerm_key_vault.main.id}/secrets/${each.value}"
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.appgw.principal_id
  depends_on           = [azurerm_key_vault_certificate.letsencrypt]
}

resource "time_sleep" "identity_rbac" {
  # Ponowne odczekanie po dodaniu certyfikatu Let's Encrypt (nowa rola musi zadzialac,
  # zanim brama sprobuje go pobrac).
  triggers = {
    certificates = join(",", keys(azurerm_role_assignment.appgw_cert))
  }
  depends_on = [
    azurerm_role_assignment.app_secrets,
    azurerm_role_assignment.appgw_cert,
    azurerm_role_assignment.acr_pull_app,
    azurerm_role_assignment.acr_pull_jobs,
  ]
  create_duration = "60s"
}

# --- Azure Container Registry ----------------------------------------------

resource "azurerm_container_registry" "main" {
  name                = "acr${var.project}${local.suffix}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "Basic"
  # Bez konta admina: logowanie wylacznie tozsamoscia Azure (az acr login, IMDS).
  admin_enabled = false
  tags          = local.tags
}

resource "azurerm_role_assignment" "acr_push_current" {
  scope                = azurerm_container_registry.main.id
  role_definition_name = "AcrPush"
  principal_id         = var.admin_object_id
}

resource "azurerm_role_assignment" "acr_pull_app" {
  scope                = azurerm_container_registry.main.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.app.principal_id
}

resource "azurerm_role_assignment" "acr_pull_jobs" {
  scope                = azurerm_container_registry.main.id
  role_definition_name = "AcrPull"
  principal_id         = azurerm_user_assigned_identity.jobs.principal_id
}

# --- Uprawnienia czlonkow grupy ----------------------------------------------

locals {
  team_roles = merge([
    for member, cfg in var.team_members : {
      for role in cfg.roles : "${member}-${role}" => { object_id = cfg.object_id, role = role }
    }
  ]...)
}

resource "azurerm_role_assignment" "team" {
  for_each             = local.team_roles
  scope                = azurerm_resource_group.main.id
  role_definition_name = each.value.role
  principal_id         = each.value.object_id
}
