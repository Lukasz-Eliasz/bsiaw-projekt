# Siec i segmentacja ruchu
#
#   10.20.0.0/24  snet-appgw  Application Gateway: jedyny element dostepny z Internetu (443)
#   10.20.1.0/24  snet-app    maszyny z aplikacja i wewnetrzny Load Balancer (L4)
#   10.20.2.0/24  snet-db     PostgreSQL (podsiec delegowana, brak dostepu publicznego)
#   10.20.3.0/27  snet-jobs   jednorazowe zadania (migracje bazy w Azure Container Instances)
#
# Kazda podsiec ma wlasna NSG z regula "Deny all" na koncu (Zero Trust): dozwolony
# jest tylko ruch wymieniony wprost.

locals {
  vnet_cidr  = "10.20.0.0/16"
  appgw_cidr = "10.20.0.0/24"
  app_cidr   = "10.20.1.0/24"
  db_cidr    = "10.20.2.0/24"
  jobs_cidr  = "10.20.3.0/27"
  lb_ip      = cidrhost(local.app_cidr, 250)
}

resource "azurerm_virtual_network" "main" {
  name                = "vnet-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  address_space       = [local.vnet_cidr]
  tags                = local.tags
}

resource "azurerm_subnet" "appgw" {
  name                 = "snet-appgw"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [local.appgw_cidr]
  # Application Gateway czyta certyfikat TLS z Key Vault przez punkt koncowy uslugi.
  service_endpoints = ["Microsoft.KeyVault"]
}

resource "azurerm_subnet" "app" {
  name                 = "snet-app"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [local.app_cidr]
  service_endpoints    = ["Microsoft.KeyVault"]
  # Nowe sieci nie maja domyslnego wyjscia do Internetu; ruch wychodzacy idzie przez NAT Gateway.
  default_outbound_access_enabled = false
}

resource "azurerm_subnet" "db" {
  name                 = "snet-db"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [local.db_cidr]

  delegation {
    name = "postgres"
    service_delegation {
      name    = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_subnet" "jobs" {
  name                            = "snet-jobs"
  resource_group_name             = azurerm_resource_group.main.name
  virtual_network_name            = azurerm_virtual_network.main.name
  address_prefixes                = [local.jobs_cidr]
  default_outbound_access_enabled = false

  delegation {
    name = "aci"
    service_delegation {
      name    = "Microsoft.ContainerInstance/containerGroups"
      actions = ["Microsoft.Network/virtualNetworks/subnets/action"]
    }
  }
}

# --- Prywatny DNS bazy: nazwa serwera rozwiazuje sie na adres w snet-db -----

resource "azurerm_private_dns_zone" "postgres" {
  name                = "${local.name}.private.postgres.database.azure.com"
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "postgres" {
  name                  = "postgres-link"
  private_dns_zone_name = azurerm_private_dns_zone.postgres.name
  resource_group_name   = azurerm_resource_group.main.name
  virtual_network_id    = azurerm_virtual_network.main.id
  registration_enabled  = false
}

# --- NAT Gateway: ruch wychodzacy maszyn (aktualizacje, obrazy z ACR) ------
# Jeden staly adres wyjsciowy; z Internetu nie da sie przez niego wejsc do sieci.

resource "azurerm_public_ip" "nat" {
  count               = local.running ? 1 : 0
  name                = "pip-nat-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
  tags                = local.tags
}

resource "azurerm_nat_gateway" "main" {
  count               = local.running ? 1 : 0
  name                = "nat-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku_name            = "Standard"
  tags                = local.tags
}

resource "azurerm_nat_gateway_public_ip_association" "main" {
  count                = local.running ? 1 : 0
  nat_gateway_id       = azurerm_nat_gateway.main[0].id
  public_ip_address_id = azurerm_public_ip.nat[0].id
}

resource "azurerm_subnet_nat_gateway_association" "app" {
  count          = local.running ? 1 : 0
  subnet_id      = azurerm_subnet.app.id
  nat_gateway_id = azurerm_nat_gateway.main[0].id
}

resource "azurerm_subnet_nat_gateway_association" "jobs" {
  count          = local.running ? 1 : 0
  subnet_id      = azurerm_subnet.jobs.id
  nat_gateway_id = azurerm_nat_gateway.main[0].id
}

# --- NSG: Application Gateway ----------------------------------------------

resource "azurerm_network_security_group" "appgw" {
  name                = "nsg-appgw-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags

  security_rule {
    name                       = "AllowHttpsFromInternet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = "Internet"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "443"
  }

  # Wymagane przez Application Gateway v2 (zarzadzanie przez Azure).
  security_rule {
    name                       = "AllowGatewayManager"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = "GatewayManager"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "65200-65535"
  }

  security_rule {
    name                       = "AllowAzureLoadBalancer"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_address_prefix      = "AzureLoadBalancer"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }

  # Port 80 (i wszystko inne) zamkniety: bez przekierowania HTTP -> HTTPS.
  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }
}

# --- NSG: maszyny z aplikacja ----------------------------------------------

resource "azurerm_network_security_group" "app" {
  name                = "nsg-app-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags

  # Aplikacja przyjmuje ruch wylacznie od Application Gateway. Load Balancer L4
  # zachowuje adres zrodlowy, wiec regula dziala tez za nim.
  security_rule {
    name                       = "AllowAppFromAppGateway"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = local.appgw_cidr
    source_port_range          = "*"
    destination_address_prefix = local.app_cidr
    destination_port_range     = "8000"
  }

  # Sondy stanu Load Balancera.
  security_rule {
    name                       = "AllowLoadBalancerProbe"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = "AzureLoadBalancer"
    source_port_range          = "*"
    destination_address_prefix = local.app_cidr
    destination_port_range     = "8000"
  }

  # SSH tylko przez Azure Bastion Developer (laczy sie z adresu 168.63.129.16).
  # Maszyny nie maja publicznych adresow IP.
  security_rule {
    name                       = "AllowSshFromBastion"
    priority                   = 120
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = "168.63.129.16"
    source_port_range          = "*"
    destination_address_prefix = local.app_cidr
    destination_port_range     = "22"
  }

  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }

  # Ruch wychodzacy: baza w snet-db oraz HTTPS/HTTP do Internetu (Key Vault,
  # ACR, Application Insights, aktualizacje systemu). Reszta zablokowana.
  security_rule {
    name                       = "AllowPostgresToDb"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = local.app_cidr
    source_port_range          = "*"
    destination_address_prefix = local.db_cidr
    destination_port_range     = "5432"
  }

  security_rule {
    name                       = "AllowWebToInternet"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = local.app_cidr
    source_port_range          = "*"
    destination_address_prefix = "Internet"
    destination_port_ranges    = ["80", "443"]
  }

  # Wiadomosci e-mail (Azure Communication Services, STARTTLS).
  security_rule {
    name                       = "AllowSmtpSubmission"
    priority                   = 120
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = local.app_cidr
    source_port_range          = "*"
    destination_address_prefix = "Internet"
    destination_port_range     = "587"
  }

  security_rule {
    name                       = "AllowAzureMonitor"
    priority                   = 130
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = local.app_cidr
    source_port_range          = "*"
    destination_address_prefix = "AzureMonitor"
    destination_port_range     = "443"
  }

  security_rule {
    name                       = "DenyAllOutbound"
    priority                   = 4096
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }
}

# --- NSG: baza danych ------------------------------------------------------

resource "azurerm_network_security_group" "db" {
  name                = "nsg-db-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags

  # Baza dostepna wylacznie z backendu (maszyny) i z zadania migracji.
  security_rule {
    name                       = "AllowPostgresFromApp"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefixes    = [local.app_cidr, local.jobs_cidr]
    source_port_range          = "*"
    destination_address_prefix = local.db_cidr
    destination_port_range     = "5432"
  }

  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }
  # Ruch wychodzacy zostaje domyslny: zarzadzany PostgreSQL wysyla kopie zapasowe
  # i logi WAL do Azure Storage.
}

# --- NSG: zadania (migracje) -----------------------------------------------

resource "azurerm_network_security_group" "jobs" {
  name                = "nsg-jobs-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags

  security_rule {
    name                       = "DenyAllInbound"
    priority                   = 4096
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "appgw" {
  subnet_id                 = azurerm_subnet.appgw.id
  network_security_group_id = azurerm_network_security_group.appgw.id
}

resource "azurerm_subnet_network_security_group_association" "app" {
  subnet_id                 = azurerm_subnet.app.id
  network_security_group_id = azurerm_network_security_group.app.id
}

resource "azurerm_subnet_network_security_group_association" "db" {
  subnet_id                 = azurerm_subnet.db.id
  network_security_group_id = azurerm_network_security_group.db.id
}

resource "azurerm_subnet_network_security_group_association" "jobs" {
  subnet_id                 = azurerm_subnet.jobs.id
  network_security_group_id = azurerm_network_security_group.jobs.id
}
