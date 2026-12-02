# Monitoring: Log Analytics (logi i metryki infrastruktury), Application Insights
# (zadania, czasy odpowiedzi, bledy, logi aplikacji), alerty i budzet.

resource "azurerm_log_analytics_workspace" "main" {
  name                = "log-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  # Twardy dzienny limit danych: ochrona kredytu przed lawina logow.
  daily_quota_gb = var.log_daily_quota_gb
  tags           = local.tags
}

resource "azurerm_application_insights" "main" {
  name                = "appi-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  workspace_id        = azurerm_log_analytics_workspace.main.id
  application_type    = "web"
  tags                = local.tags
}

resource "azurerm_monitor_action_group" "email" {
  name                = "ag-${local.name}"
  resource_group_name = azurerm_resource_group.main.name
  short_name          = "bsiaw"
  tags                = local.tags

  email_receiver {
    name                    = "zespol"
    email_address           = var.alert_email
    use_common_alert_schema = true
  }
}

# --- Budzet ----------------------------------------------------------------

resource "azurerm_consumption_budget_resource_group" "main" {
  name              = "budget-${local.name}"
  resource_group_id = azurerm_resource_group.main.id
  amount            = var.monthly_budget_usd
  time_grain        = "Monthly"

  time_period {
    start_date = formatdate("YYYY-MM-01'T'00:00:00Z", timestamp())
  }

  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      enabled        = true
      threshold      = notification.value
      operator       = "GreaterThanOrEqualTo"
      threshold_type = "Actual"
      contact_emails = [var.alert_email]
    }
  }

  # Prognoza: ostrzezenie, zanim wydatki faktycznie przekrocza budzet.
  notification {
    enabled        = true
    threshold      = 100
    operator       = "GreaterThanOrEqualTo"
    threshold_type = "Forecasted"
    contact_emails = [var.alert_email]
  }

  lifecycle {
    ignore_changes = [time_period]
  }
}

# --- Ustawienia diagnostyczne: logi uslug do Log Analytics -----------------

resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  name                       = "to-log-analytics"
  target_resource_id         = azurerm_key_vault.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category_group = "audit" # kto i kiedy czytal sekrety
  }
  enabled_metric {
    category = "AllMetrics"
  }
}

resource "azurerm_monitor_diagnostic_setting" "postgres" {
  name                       = "to-log-analytics"
  target_resource_id         = azurerm_postgresql_flexible_server.main.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id

  enabled_log {
    category_group = "allLogs"
  }
  enabled_metric {
    category = "AllMetrics"
  }
}

resource "azurerm_monitor_diagnostic_setting" "appgw" {
  count                      = local.running ? 1 : 0
  name                       = "to-log-analytics"
  target_resource_id         = azurerm_application_gateway.main[0].id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.main.id
  # Osobne tabele (AGWAccessLogs, AGWFirewallLogs) zamiast wspolnej AzureDiagnostics.
  log_analytics_destination_type = "Dedicated"

  # Logi dostepu (kazde zadanie) i logi WAF (zablokowane ataki).
  enabled_log {
    category_group = "allLogs"
  }
  enabled_metric {
    category = "AllMetrics"
  }
}

# --- Agent Azure Monitor na maszynach: CPU, RAM, dysk i logi systemowe -------

resource "azurerm_monitor_data_collection_rule" "vm" {
  name                = "dcr-vm-${local.name}"
  location            = azurerm_resource_group.main.location
  resource_group_name = azurerm_resource_group.main.name
  tags                = local.tags

  destinations {
    log_analytics {
      name                  = "law"
      workspace_resource_id = azurerm_log_analytics_workspace.main.id
    }
  }

  data_flow {
    streams      = ["Microsoft-Perf", "Microsoft-Syslog"]
    destinations = ["law"]
  }

  data_sources {
    performance_counter {
      name                          = "perf"
      streams                       = ["Microsoft-Perf"]
      sampling_frequency_in_seconds = 60
      counter_specifiers = [
        "Processor(*)\\% Processor Time",
        "Memory(*)\\% Used Memory",
        "Memory(*)\\Available MBytes Memory",
        "Logical Disk(*)\\% Used Space",
        "Logical Disk(*)\\Free Megabytes",
        "Network(*)\\Total Bytes",
      ]
    }

    # Logi kontenera aplikacji (sterownik syslog Dockera, facility daemon),
    # w tym linie "SECURITY {...}" ze zdarzeniami bezpieczenstwa, oraz logi SSH (auth).
    syslog {
      name           = "syslog"
      streams        = ["Microsoft-Syslog"]
      facility_names = ["daemon", "auth", "authpriv"]
      log_levels     = ["Info", "Notice", "Warning", "Error", "Critical", "Alert", "Emergency"]
    }
  }
}

# Powiazanie reguly z maszynami. W Scale Secie w trybie Flexible kazda maszyna jest
# osobnym zasobem, a powiazanie z samym Scale Setem do maszyn nie trafia. Robi to
# wbudowana polityka Azure (DeployIfNotExists): kazda maszyna z Linuksem w grupie
# zasobow, takze dodana przez autoskalowanie, dostaje powiazanie z ta regula.

# Wbudowana definicja "Configure Linux Machines to be associated with a Data Collection
# Rule or a Data Collection Endpoint". Podajemy jej stale ID zamiast wyszukiwania po
# nazwie, bo wyszukiwanie wymaga odczytu na poziomie calej subskrypcji.
locals {
  dcr_linux_policy_id = "/providers/Microsoft.Authorization/policyDefinitions/2ea82cdd-f2e8-4500-af75-67a2e084ca74"
}

resource "azurerm_resource_group_policy_assignment" "dcr_linux" {
  name                 = "dcr-linux-${local.name}"
  display_name         = "Monitoring maszyn: powiazanie z ${azurerm_monitor_data_collection_rule.vm.name}"
  resource_group_id    = azurerm_resource_group.main.id
  policy_definition_id = local.dcr_linux_policy_id
  location             = azurerm_resource_group.main.location

  # Tozsamosc, ktora polityka tworzy powiazania na maszynach.
  identity {
    type = "SystemAssigned"
  }

  parameters = jsonencode({
    dcrResourceId          = { value = azurerm_monitor_data_collection_rule.vm.id }
    resourceType           = { value = "Microsoft.Insights/dataCollectionRules" }
    scopeToSupportedImages = { value = false }
  })
}

# Uprawnienia wymagane przez polityke do tworzenia powiazan (tylko w tej grupie zasobow).
resource "azurerm_role_assignment" "dcr_policy" {
  for_each             = toset(["Monitoring Contributor", "Log Analytics Contributor"])
  scope                = azurerm_resource_group.main.id
  role_definition_name = each.value
  principal_id         = azurerm_resource_group_policy_assignment.dcr_linux.identity[0].principal_id
}

# --- Alerty ----------------------------------------------------------------

# Wiecej niz 10 nieudanych logowan w 5 minut: mozliwy atak na hasla.
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "failed_logins" {
  name                 = "alert-failed-logins-${local.name}"
  location             = azurerm_resource_group.main.location
  resource_group_name  = azurerm_resource_group.main.name
  scopes               = [azurerm_application_insights.main.id]
  description          = "Wiecej niz 10 nieudanych logowan w ciagu 5 minut."
  severity             = 2
  evaluation_frequency = "PT5M"
  window_duration      = "PT5M"
  tags                 = local.tags

  criteria {
    query                   = <<-KQL
      traces
      | where tostring(customDimensions.security_event) == "login_failed"
      | summarize failed = count()
    KQL
    time_aggregation_method = "Total"
    metric_measure_column   = "failed"
    operator                = "GreaterThan"
    threshold               = 10

    failing_periods {
      minimum_failing_periods_to_trigger_alert = 1
      number_of_evaluation_periods             = 1
    }
  }

  action {
    action_groups = [azurerm_monitor_action_group.email.id]
  }
}

resource "azurerm_monitor_metric_alert" "postgres_cpu" {
  name                = "alert-psql-cpu-${local.name}"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_postgresql_flexible_server.main.id]
  description         = "Procesor bazy powyzej 80% przez 15 minut."
  severity            = 3
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = local.tags

  criteria {
    metric_namespace = "Microsoft.DBforPostgreSQL/flexibleServers"
    metric_name      = "cpu_percent"
    aggregation      = "Average"
    operator         = "GreaterThan"
    threshold        = 80
  }

  action {
    action_group_id = azurerm_monitor_action_group.email.id
  }
}

resource "azurerm_monitor_metric_alert" "postgres_storage" {
  name                = "alert-psql-storage-${local.name}"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_postgresql_flexible_server.main.id]
  description         = "Dysk bazy zajety w ponad 80%."
  severity            = 2
  frequency           = "PT15M"
  window_size         = "PT30M"
  tags                = local.tags

  criteria {
    metric_namespace = "Microsoft.DBforPostgreSQL/flexibleServers"
    metric_name      = "storage_percent"
    aggregation      = "Maximum"
    operator         = "GreaterThan"
    threshold        = 80
  }

  action {
    action_group_id = azurerm_monitor_action_group.email.id
  }
}

resource "azurerm_monitor_metric_alert" "appgw_unhealthy" {
  count               = local.running ? 1 : 0
  name                = "alert-appgw-unhealthy-${local.name}"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_application_gateway.main[0].id]
  description         = "Application Gateway widzi niedzialajaca instancje aplikacji."
  severity            = 1
  frequency           = "PT1M"
  window_size         = "PT5M"
  tags                = local.tags

  criteria {
    metric_namespace = "Microsoft.Network/applicationGateways"
    metric_name      = "UnhealthyHostCount"
    aggregation      = "Average"
    operator         = "GreaterThan"
    threshold        = 0
  }

  action {
    action_group_id = azurerm_monitor_action_group.email.id
  }
}

resource "azurerm_monitor_metric_alert" "appgw_5xx" {
  count               = local.running ? 1 : 0
  name                = "alert-appgw-5xx-${local.name}"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_application_gateway.main[0].id]
  description         = "Wiecej niz 10 odpowiedzi 5xx w ciagu 5 minut."
  severity            = 2
  frequency           = "PT1M"
  window_size         = "PT5M"
  tags                = local.tags

  criteria {
    metric_namespace = "Microsoft.Network/applicationGateways"
    metric_name      = "ResponseStatus"
    aggregation      = "Total"
    operator         = "GreaterThan"
    threshold        = 10

    dimension {
      name     = "HttpStatusGroup"
      operator = "Include"
      values   = ["5xx"]
    }
  }

  action {
    action_group_id = azurerm_monitor_action_group.email.id
  }
}

resource "azurerm_monitor_metric_alert" "vm_cpu" {
  count               = local.running ? 1 : 0
  name                = "alert-vm-cpu-${local.name}"
  resource_group_name = azurerm_resource_group.main.name
  scopes              = [azurerm_orchestrated_virtual_machine_scale_set.app[0].id]
  description         = "Sredni procesor maszyn powyzej 85% przez 15 minut."
  severity            = 3
  frequency           = "PT5M"
  window_size         = "PT15M"
  tags                = local.tags

  criteria {
    metric_namespace = "Microsoft.Compute/virtualMachineScaleSets"
    metric_name      = "Percentage CPU"
    aggregation      = "Average"
    operator         = "GreaterThan"
    threshold        = 85
  }

  action {
    action_group_id = azurerm_monitor_action_group.email.id
  }
}
