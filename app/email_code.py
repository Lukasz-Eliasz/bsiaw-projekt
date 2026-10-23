import hashlib
import hmac
import secrets
from datetime import timedelta

from flask import current_app

from . import mail
from .models import User
from .timeutil import as_utc, utcnow

CODE_LIFETIME = timedelta(minutes=10)
RESEND_INTERVAL = timedelta(seconds=60)
MAX_FAILED_ATTEMPTS = 5


def _digest(user: User, code: str) -> str:
    # HMAC z kluczem aplikacji: sam wyciek bazy nie pozwala odgadnac kodu
    # przez sprawdzenie miliona mozliwosci.
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"{user.id}:{code}".encode(), hashlib.sha256).hexdigest()


def can_send(user: User) -> bool:
    sent_at = as_utc(user.two_factor_code_sent_at)
    return sent_at is None or utcnow() - sent_at >= RESEND_INTERVAL


def issue(user: User) -> bool:
    """Generuje nowy kod, zapisuje jego skrot i wysyla go e-mailem.

    Nowy kod uniewaznia poprzedni. Zmiany zapisuje wywolujacy (db.session.commit()).
    Zwraca False, gdy wiadomosci nie udalo sie wyslac.
    """
    code = f"{secrets.randbelow(1_000_000):06d}"
    now = utcnow()
    user.two_factor_code_hash = _digest(user, code)
    user.two_factor_code_expires_at = now + CODE_LIFETIME
    user.two_factor_code_sent_at = now
    user.two_factor_failed_attempts = 0
    return mail.send_two_factor_code(user.email, code)


def clear(user: User) -> None:
    user.two_factor_code_hash = None
    user.two_factor_code_expires_at = None
    user.two_factor_failed_attempts = 0


def verify(user: User, code: str) -> bool:
    """Sprawdza kod. Poprawny kod dziala tylko raz, a po 5 bledach kod jest uniewazniany.

    Zmiany zapisuje wywolujacy (db.session.commit()).
    """
    expires_at = as_utc(user.two_factor_code_expires_at)
    if user.two_factor_code_hash is None or expires_at is None or expires_at <= utcnow():
        return False

    code = code.strip().replace(" ", "")
    if hmac.compare_digest(_digest(user, code), user.two_factor_code_hash):
        clear(user)
        return True

    user.two_factor_failed_attempts += 1
    if user.two_factor_failed_attempts >= MAX_FAILED_ATTEMPTS:
        clear(user)
    return False


def is_active(user: User) -> bool:
    """Czy uzytkownik ma jeszcze wazny kod (nie wygasl i nie zostal zablokowany)."""
    expires_at = as_utc(user.two_factor_code_expires_at)
    return user.two_factor_code_hash is not None and expires_at is not None and expires_at > utcnow()
