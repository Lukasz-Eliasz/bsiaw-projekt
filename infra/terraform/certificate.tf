# Zaufany certyfikat TLS z Let's Encrypt (punkt 11 instrukcji).
#
# Walidacja rekordem DNS (wyzwanie DNS-01): Terraform tworzy w strefie Azure DNS
# tymczasowy rekord TXT _acme-challenge.<domena>, Let's Encrypt sprawdza go i wystawia
# certyfikat, po czym rekord jest usuwany. Nie trzeba otwierac portu 80 (walidacja HTTP
# wymagalaby go), wiec strona dalej dziala wylacznie na 443.
#
# Certyfikat trafia do Key Vault, skad bierze go Application Gateway. Let's Encrypt
# wystawia certyfikaty na krotki czas; "terraform apply" odnawia go, gdy do konca
# waznosci zostaje mniej niz 30 dni.

locals {
  use_letsencrypt = var.tls_certificate == "letsencrypt"
}

resource "terraform_data" "tls_requirements" {
  lifecycle {
    precondition {
      condition     = !local.use_letsencrypt || var.domain_name != null
      error_message = "Certyfikat Let's Encrypt wymaga ustawienia domain_name."
    }
  }
}

# Konto w Let's Encrypt (klucz konta generuje provider).
resource "acme_registration" "main" {
  count                 = local.use_letsencrypt ? 1 : 0
  email_address         = var.alert_email # powiadomienia o wygasajacych certyfikatach
  account_key_algorithm = "ECDSA"
}

resource "random_password" "pfx" {
  count   = local.use_letsencrypt ? 1 : 0
  length  = 32
  special = false
}

resource "acme_certificate" "main" {
  count                    = local.use_letsencrypt ? 1 : 0
  account_key_pem          = acme_registration.main[0].account_key_pem
  common_name              = var.domain_name
  key_type                 = "2048" # RSA 2048: obslugiwany przez Application Gateway
  min_days_remaining       = 30
  certificate_p12_password = random_password.pfx[0].result

  # Sprawdzamy rekord bezposrednio na publicznych resolverach, a nie na lokalnym
  # DNS maszyny, ktory moze pamietac stara odpowiedz.
  recursive_nameservers = ["1.1.1.1:53", "8.8.8.8:53"]

  dns_challenge {
    provider = "azuredns"
    config = {
      # Uprawnienia z "az login" osoby uruchamiajacej Terraform.
      AZURE_AUTH_METHOD     = "cli"
      AZURE_SUBSCRIPTION_ID = var.subscription_id
      AZURE_TENANT_ID       = data.azurerm_client_config.current.tenant_id
      AZURE_RESOURCE_GROUP  = azurerm_resource_group.main.name
      AZURE_ZONE_NAME       = var.domain_name
    }
  }

  depends_on = [azurerm_dns_zone.main, terraform_data.tls_requirements]
}

resource "azurerm_key_vault_certificate" "letsencrypt" {
  count        = local.use_letsencrypt ? 1 : 0
  name         = "tls-letsencrypt-${replace(var.domain_name, ".", "-")}"
  key_vault_id = azurerm_key_vault.main.id
  depends_on   = [time_sleep.kv_rbac]

  # Kazde odnowienie w acme_certificate to nowa wersja certyfikatu w Key Vault;
  # brama korzysta z adresu bez wersji, wiec pobierze ja sama.
  certificate {
    contents = acme_certificate.main[0].certificate_p12
    password = random_password.pfx[0].result
  }
}

locals {
  # Certyfikat podpiety do Application Gateway.
  tls_certificate_name      = local.use_letsencrypt ? azurerm_key_vault_certificate.letsencrypt[0].name : azurerm_key_vault_certificate.tls.name
  tls_certificate_secret_id = local.use_letsencrypt ? azurerm_key_vault_certificate.letsencrypt[0].versionless_secret_id : azurerm_key_vault_certificate.tls.versionless_secret_id
}
