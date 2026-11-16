import smtplib
import ssl
from email.message import EmailMessage

from flask import current_app

# Bez ustawionego SMTP_HOST wiadomosci trafiaja do logow serwera (tryb laboratoryjny).
# Po uzupelnieniu SMTP_* w pliku .env wysylane sa prawdziwe e-maile.


def _send(to: str, subject: str, body: str, log_line: str) -> bool:
    config = current_app.config
    if not config.get("SMTP_HOST"):
        current_app.logger.info("[E-MAIL] Do: %s | %s", to, log_line)
        return True

    message = EmailMessage()
    message["From"] = config["MAIL_FROM"]
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)
    try:
        with smtplib.SMTP(config["SMTP_HOST"], config["SMTP_PORT"], timeout=10) as smtp:
            smtp.starttls(context=ssl.create_default_context())   # szyfrowane polaczenie
            if config.get("SMTP_USER"):
                smtp.login(config["SMTP_USER"], config["SMTP_PASSWORD"])
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException):
        current_app.logger.exception("Nie udalo sie wyslac e-maila do %s", to)
        return False
    # W logach nie zapisujemy tresci: kod i link zna tylko wlasciciel skrzynki.
    current_app.logger.info("[E-MAIL] Wyslano wiadomosc '%s' do %s", subject, to)
    return True


def send_password_reset(email: str, link: str) -> bool:
    return _send(
        email,
        "Zmiana hasła",
        "Otrzymaliśmy prośbę o zmianę hasła.\n\n"
        f"Aby ustawić nowe hasło, otwórz link (ważny 15 minut):\n{link}\n\n"
        "Jeśli to nie Ty, zignoruj tę wiadomość.",
        f"Link do resetu hasla: {link}",
    )


def send_security_notice(email: str, what: str) -> bool:
    """Powiadomienie o zmianie zabezpieczen konta. Wlasciciel dowie sie, jesli to nie on."""
    return _send(
        email,
        "Zmiana zabezpieczeń konta",
        f"{what}\n\n"
        "Jeśli to Ty, nic nie musisz robić.\n"
        "Jeśli to nie Ty, natychmiast zmień hasło przez opcję „Nie pamiętasz hasła?” na stronie logowania.",
        f"Powiadomienie: {what}",
    )
