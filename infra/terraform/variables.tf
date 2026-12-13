# --- Wymagane ---------------------------------------------------------------

variable "subscription_id" {
  description = "ID subskrypcji Azure for Students (az account show --query id -o tsv)."
  type        = string
}

variable "admin_ip_cidrs" {
  description = "Publiczne adresy IP, z ktorych uruchamiasz Terraform (np. [\"203.0.113.7/32\"]). Tylko z nich mozna zarzadzac sekretami w Key Vault."
  type        = list(string)

  validation {
    condition     = length(var.admin_ip_cidrs) > 0
    error_message = "Podaj co najmniej jeden adres, np. wynik: curl -s https://api.ipify.org"
  }
}

variable "admin_object_id" {
  description = "Object ID konta administratora w Entra ID (az ad signed-in-user show --query id -o tsv). Dostaje role Key Vault Administrator i AcrPush. Podajemy go jawnie, bo Terraform uruchamiaja rozne tozsamosci (osoba lokalnie, GitHub Actions)."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.admin_object_id))
    error_message = "Podaj Object ID w formacie GUID: az ad signed-in-user show --query id -o tsv"
  }
}

variable "ssh_public_key" {
  description = "Klucz publiczny SSH (zawartosc pliku .pub) do logowania na maszyny przez Azure Bastion."
  type        = string
}

variable "alert_email" {
  description = "Adres e-mail na alerty: koszty, awarie, nieudane logowania."
  type        = string
}

# --- Wlacznik ---------------------------------------------------------------

variable "app_running" {
  description = <<-EOT
    true: dziala cala aplikacja (maszyny, Load Balancer, Application Gateway, NAT Gateway).
    false: zostaje tylko warstwa trwala (siec, baza, Key Vault, ACR, logi), a najdrozsze
    elementy sa usuwane. Tak wylaczasz srodowisko po zajeciach bez utraty danych.
  EOT
  type        = bool
  default     = false
}

# --- Ustawienia z wartosciami domyslnymi ------------------------------------

variable "location" {
  description = "Region Azure. Subskrypcja studencka pozwala na: swedencentral, norwayeast, switzerlandnorth, austriaeast, belgiumcentral."
  type        = string
  default     = "swedencentral"
}

variable "project" {
  description = "Prefiks nazw zasobow (male litery i cyfry)."
  type        = string
  default     = "bsiaw"

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{2,9}$", var.project))
    error_message = "Od 3 do 10 znakow: male litery i cyfry, na poczatku litera."
  }
}

variable "domain_name" {
  description = "Wlasna domena (np. forum.example.pl). Puste: adres <project>-<sufiks>.<region>.cloudapp.azure.com."
  type        = string
  default     = null
}

variable "tls_certificate" {
  description = <<-EOT
    Zrodlo certyfikatu TLS bramy:
    "self-signed" - samopodpisany z Key Vault (przegladarka pokazuje ostrzezenie),
    "letsencrypt" - zaufany certyfikat Let's Encrypt z walidacja rekordem DNS (wymaga
    domain_name i serwerow DNS domeny ustawionych na Azure DNS).
  EOT
  type        = string
  default     = "self-signed"

  validation {
    condition     = contains(["self-signed", "letsencrypt"], var.tls_certificate)
    error_message = "Dozwolone: self-signed albo letsencrypt."
  }
}

variable "letsencrypt_staging" {
  description = "true: testowy serwer Let's Encrypt (certyfikat niezaufany, ale bez limitow). Do sprawdzenia konfiguracji."
  type        = bool
  default     = false
}

variable "app_image_tag" {
  description = "Tag obrazu aplikacji w Azure Container Registry. Zmiana uruchamia ponownie migracje bazy."
  type        = string
  default     = "latest"
}

variable "vm_size" {
  description = "Rozmiar maszyn z aplikacja."
  type        = string
  default     = "Standard_B2ls_v2" # 2 vCPU, 4 GB; w Sweden Central brak serii B v1, a B2als_v2 bywa niedostepny (AllocationFailed)
}

variable "vm_instances" {
  description = "Liczba maszyn na start (minimum autoskalowania)."
  type        = number
  default     = 2
}

variable "vm_max_instances" {
  description = "Maksymalna liczba maszyn przy autoskalowaniu. Uwaga na limit vCPU subskrypcji studenckiej."
  type        = number
  default     = 3
}

variable "postgres_version" {
  type    = string
  default = "16"
}

variable "postgres_sku" {
  description = "Najmniejszy rozmiar Burstable; w ofercie studenckiej czesc godzin jest darmowa."
  type        = string
  default     = "B_Standard_B1ms"
}

variable "backup_retention_days" {
  description = "Ile dni przechowywac kopie zapasowe bazy (7-35)."
  type        = number
  default     = 7
}

variable "waf_mode" {
  description = "Prevention blokuje ataki, Detection tylko je loguje (przydatne przy szukaniu falszywych alarmow)."
  type        = string
  default     = "Prevention"

  validation {
    condition     = contains(["Prevention", "Detection"], var.waf_mode)
    error_message = "Dozwolone: Prevention albo Detection."
  }
}

variable "ddos_ip_protection" {
  description = <<-EOT
    Azure DDoS IP Protection dla publicznego adresu Application Gateway (ochrona L3/L4
    z dostrajaniem do ruchu tego adresu, telemetria i alerty ataku). Platna za kazda
    godzine istnienia adresu (199 USD/mies. liczone na 730 h, ok. 0,27 USD/h); adres
    istnieje tylko przy wlaczonym srodowisku. false: darmowa, podstawowa ochrona
    infrastruktury Azure (DDoS Infrastructure Protection).
  EOT
  type    = bool
  default = false
}

variable "appgw_max_capacity" {
  type    = number
  default = 2
}

variable "monthly_budget_usd" {
  description = "Miesieczny budzet grupy zasobow; e-mail przy 50%, 80% i 100%."
  type        = number
  default     = 30
}

variable "log_daily_quota_gb" {
  description = "Dzienny limit danych w Log Analytics (ochrona kredytu)."
  type        = number
  default     = 0.5
}

variable "encryption_at_host" {
  description = "Szyfrowanie dyskow i cache na hoscie. Wymaga wczesniejszego: az feature register --namespace Microsoft.Compute --name EncryptionAtHost"
  type        = bool
  default     = false
}

variable "ci_ip_cidrs" {
  description = "Adresy dopisywane tymczasowo do zapory Key Vault przez infra/scripts/srodowisko.sh (np. serwer GitHub Actions). Nie ustawiaj recznie."
  type        = list(string)
  default     = []
}

variable "team_members" {
  description = "Czlonkowie grupy i ich role na grupie zasobow (najmniejsze uprawnienia), np. { iga = { object_id = \"...\", roles = [\"Reader\"] } }."
  type = map(object({
    object_id = string
    roles     = list(string)
  }))
  default = {}
}

# --- Poczta (opcjonalnie, Azure Communication Services) ----------------------

variable "smtp_host" {
  type    = string
  default = ""
}

variable "smtp_user" {
  type    = string
  default = ""
}

variable "smtp_password" {
  type      = string
  default   = ""
  sensitive = true
}

variable "mail_from" {
  type    = string
  default = ""
}
