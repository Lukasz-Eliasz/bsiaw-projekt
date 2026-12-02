terraform {
  required_version = ">= 1.6"

  # Wspolny stan w Azure Storage, tworzony raz skryptem infra/scripts/github-bootstrap.sh.
  # Dostep wylacznie przez Entra ID (klucze konta magazynu sa wylaczone), a blokada
  # stanu (lease bloba) nie pozwala dwom osobom uruchomic apply jednoczesnie.
  # Ta sama konfiguracja dziala lokalnie (az login) i w GitHub Actions (OIDC).
  backend "azurerm" {
    resource_group_name  = "rg-bsiaw-tfstate"
    storage_account_name = "sttfbsiaw5xp10"
    container_name       = "tfstate"
    key                  = "bsiaw.tfstate"
    use_azuread_auth     = true
  }

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.70"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
    time = {
      source  = "hashicorp/time"
      version = "~> 0.12"
    }
    acme = {
      source  = "vancluever/acme"
      version = "~> 2.40"
    }
  }
}

provider "azurerm" {
  subscription_id = var.subscription_id

  # Dostawcy zasobow sa juz zarejestrowani w subskrypcji. Bez tej opcji provider
  # probuje rejestrowac je przy kazdym uruchomieniu, a to wymaga uprawnien na
  # poziomie calej subskrypcji, ktorych tozsamosc GitHub Actions celowo nie ma.
  resource_provider_registrations = "none"

  features {
    key_vault {
      # Po "terraform destroy" Key Vault i sekrety sa od razu trwale usuwane,
      # wiec mozna postawic srodowisko ponownie pod ta sama nazwa.
      purge_soft_delete_on_destroy               = true
      purge_soft_deleted_secrets_on_destroy      = true
      purge_soft_deleted_certificates_on_destroy = true
      recover_soft_deleted_key_vaults            = true
    }
    resource_group {
      prevent_deletion_if_contains_resources = false
    }
  }
}

# Let's Encrypt (uzywany tylko przy tls_certificate = "letsencrypt").
provider "acme" {
  server_url = var.letsencrypt_staging ? "https://acme-staging-v02.api.letsencrypt.org/directory" : "https://acme-v02.api.letsencrypt.org/directory"
}
