# Application Gateway (L7) z WAF: jedyny publiczny punkt wejscia.
#
# - nasluchuje WYLACZNIE na 443 (brak listenera i reguly NSG dla portu 80, wiec
#   nie ma przekierowania HTTP -> HTTPS),
# - TLS 1.2+ z certyfikatem z Key Vault,
# - WAF w trybie Prevention: Microsoft Default Rule Set 2.1 (OWASP) + boty
#   + limit prob logowania i ogolny limit zadan z jednego IP,
# - przekazuje ruch do wewnetrznego Load Balancera L4.

resource "azurerm_web_application_firewall_policy" "main" {
  name                = "waf-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags

  policy_settings {
    enabled                     = true
    mode                        = var.waf_mode
    request_body_check          = true
    max_request_body_size_in_kb = 128
    file_upload_limit_in_mb     = 1
  }

  managed_rules {
    # Wyjatki od regul OWASP dla wartosci, ktore podpisuje sam serwer kluczem tajnym:
    # token CSRF w formularzach i ciasteczko sesji Flaska. To dlugie losowe ciagi
    # (base64 z kropkami, myslnikami), w ktorych przypadkowe "--" reguly SQL Injection
    # biora za komentarz SQL i blokuja zwykle formularze. Aplikacja odrzuca kazda
    # zmieniona wartosc (bledny podpis), wiec wyjatek nie otwiera drogi ataku.
    # Tresc formularzy (przepisy, komentarze, loginy) dalej jest sprawdzana.
    exclusion {
      match_variable          = "RequestArgNames"
      selector_match_operator = "Equals"
      selector                = "csrf_token"
    }
    exclusion {
      match_variable          = "RequestCookieNames"
      selector_match_operator = "Equals"
      selector                = "session"
    }

    managed_rule_set {
      type    = "Microsoft_DefaultRuleSet"
      version = "2.1"
    }
    managed_rule_set {
      type    = "Microsoft_BotManagerRuleSet"
      version = "1.1"
    }
  }

  # Ochrona formularzy przed zgadywaniem hasel i spamem: najwyzej 20 wyslan
  # na minute z jednego adresu IP (niezaleznie od limitow w samej aplikacji).
  custom_rules {
    name                 = "LimitAuthForms"
    priority             = 10
    rule_type            = "RateLimitRule"
    action               = "Block"
    rate_limit_duration  = "OneMin"
    rate_limit_threshold = 20
    group_rate_limit_by  = "ClientAddr"

    match_conditions {
      match_variables {
        variable_name = "RequestMethod"
      }
      operator     = "Equal"
      match_values = ["POST"]
    }

    match_conditions {
      match_variables {
        variable_name = "RequestUri"
      }
      operator     = "BeginsWith"
      transforms   = ["Lowercase"]
      match_values = ["/login", "/register", "/forgot-password", "/reset-password", "/account/password"]
    }
  }

  # Ogolny limit zadan z jednego adresu IP (wszystkie adresy, wszystkie metody):
  # ogranicza zalewanie aplikacji zadaniami (DoS w warstwie 7), skanowanie i scraping.
  # Zwykle korzystanie to kilka-kilkanascie zadan na minute (strona + CSS + JS),
  # wiec 300/min zostawia duzy zapas, takze dla kilku osob za jednym NAT-em (np. sala).
  custom_rules {
    name                 = "LimitAllRequests"
    priority             = 20
    rule_type            = "RateLimitRule"
    action               = "Block"
    rate_limit_duration  = "OneMin"
    rate_limit_threshold = 300
    group_rate_limit_by  = "ClientAddr"

    match_conditions {
      match_variables {
        variable_name = "RequestUri"
      }
      operator     = "BeginsWith"
      match_values = ["/"]
    }
  }
}

resource "azurerm_public_ip" "appgw" {
  count               = local.running ? 1 : 0
  name                = "pip-appgw-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  allocation_method   = "Static"
  sku                 = "Standard"
  domain_name_label   = local.dns_label
  # Anti-DDoS (zmienna ddos_ip_protection): Enabled = platna DDoS IP Protection na tym
  # adresie; VirtualNetworkInherited = domyslna, darmowa ochrona infrastruktury Azure.
  ddos_protection_mode = var.ddos_ip_protection ? "Enabled" : "VirtualNetworkInherited"
  tags                 = local.tags
}

locals {
  gw = {
    ip_config       = "gateway-ip"
    frontend        = "public"
    https_port      = "https-443"
    listener        = "https"
    certificate     = "tls"
    backend_pool    = "internal-lb"
    backend_setting = "app-8000"
    probe           = "health"
    rewrites        = "headers"
  }

  # Polityka HSTS (RFC 6797) wysylana przez brame. Wymagania listy preload przegladarek:
  # max-age co najmniej rok, includeSubDomains, preload.
  hsts_header = "max-age=31536000; includeSubDomains; preload"
}

resource "azurerm_application_gateway" "main" {
  count               = local.running ? 1 : 0
  name                = "agw-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  firewall_policy_id  = azurerm_web_application_firewall_policy.main.id
  tags                = local.tags

  force_firewall_policy_association = true

  sku {
    name = "WAF_v2"
    tier = "WAF_v2"
  }

  autoscale_configuration {
    min_capacity = 1
    max_capacity = var.appgw_max_capacity
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.appgw.id]
  }

  gateway_ip_configuration {
    name      = local.gw.ip_config
    subnet_id = azurerm_subnet.appgw.id
  }

  frontend_ip_configuration {
    name                 = local.gw.frontend
    public_ip_address_id = azurerm_public_ip.appgw[0].id
  }

  frontend_port {
    name = local.gw.https_port
    port = 443
  }

  ssl_certificate {
    name = local.gw.certificate
    # Wersja bez numeru: po odnowieniu certyfikatu w Key Vault brama sama go pobierze.
    key_vault_secret_id = local.tls_certificate_secret_id
  }

  # Tylko TLS 1.2 i 1.3, silne szyfry.
  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20220101S"
  }

  http_listener {
    name                           = local.gw.listener
    frontend_ip_configuration_name = local.gw.frontend
    frontend_port_name             = local.gw.https_port
    protocol                       = "Https"
    ssl_certificate_name           = local.gw.certificate
  }

  backend_address_pool {
    name         = local.gw.backend_pool
    ip_addresses = [local.lb_ip]
  }

  probe {
    name                = local.gw.probe
    protocol            = "Http"
    host                = "127.0.0.1"
    path                = "/health"
    interval            = 15
    timeout             = 10
    unhealthy_threshold = 3

    match {
      status_code = ["200-399"]
    }
  }

  # Ruch brama -> aplikacja idzie wewnatrz sieci wirtualnej po HTTP.
  # Naglowek Host z zadania przegladarki jest zachowany (potrzebny ochronie CSRF).
  backend_http_settings {
    name                  = local.gw.backend_setting
    port                  = 8000
    protocol              = "Http"
    cookie_based_affinity = "Disabled"
    request_timeout       = 30
    probe_name            = local.gw.probe
  }

  rewrite_rule_set {
    name = local.gw.rewrites

    # Application Gateway dopisuje do X-Forwarded-For adres klienta Z PORTEM
    # (1.2.3.4:5678). Aplikacja potrzebuje samego adresu.
    rewrite_rule {
      name          = "x-forwarded-for-without-port"
      rule_sequence = 100

      request_header_configuration {
        header_name  = "X-Forwarded-For"
        header_value = "{var_add_x_forwarded_for_proxy}"
      }
    }

    # Nie zdradzamy, jakiego serwera uzywa aplikacja.
    rewrite_rule {
      name          = "hide-server-header"
      rule_sequence = 110

      response_header_configuration {
        header_name  = "Server"
        header_value = ""
      }
    }

    # HSTS ustawia tez aplikacja (app/security_headers.py), ale tylko gdy rozpozna HTTPS.
    # Brama konczy TLS, wiec dokleja naglowek do kazdej odpowiedzi z aplikacji niezaleznie
    # od tego. Wartosc taka sama jak w aplikacji (rok, subdomeny, zgoda na liste preload).
    rewrite_rule {
      name          = "hsts"
      rule_sequence = 120

      response_header_configuration {
        header_name  = "Strict-Transport-Security"
        header_value = local.hsts_header
      }
    }
  }

  request_routing_rule {
    name                       = "https-to-app"
    priority                   = 100
    rule_type                  = "Basic"
    http_listener_name         = local.gw.listener
    backend_address_pool_name  = local.gw.backend_pool
    backend_http_settings_name = local.gw.backend_setting
    rewrite_rule_set_name      = local.gw.rewrites
  }

  depends_on = [
    azurerm_subnet_network_security_group_association.appgw,
    time_sleep.identity_rbac,
  ]
}

# --- Wlasna domena (gdy podano domain_name) ---------------------------------

resource "azurerm_dns_zone" "main" {
  count               = var.domain_name != null ? 1 : 0
  name                = var.domain_name
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags
}

# Rekord aliasu: wskazuje zasob (publiczny IP bramy), wiec sam sie aktualizuje.
resource "azurerm_dns_a_record" "app" {
  count               = var.domain_name != null && local.running ? 1 : 0
  name                = "@"
  zone_name           = azurerm_dns_zone.main[0].name
  resource_group_name = azurerm_resource_group.main.name
  ttl                 = 300
  target_resource_id  = azurerm_public_ip.appgw[0].id
}
