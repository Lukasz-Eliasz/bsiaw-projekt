"""Weryfikacja dwuetapowa: kody TOTP z aplikacji (np. Google Authenticator) i kody zapasowe.

Zmiany w obiekcie uzytkownika zapisuje wywolujacy (db.session.commit()).
"""
import hashlib
import hmac
import io
import secrets
import time
from datetime import timedelta

import pyotp
import qrcode
import qrcode.image.svg
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app
from sqlalchemy import delete, select

from . import audit
from .extensions import db
from .models import RecoveryCode, User
from .timeutil import as_utc, utcnow

ISSUER = "Forum gastronomiczne"
TOTP_INTERVAL = 30          # nowy kod co 30 sekund (standard RFC 6238)
TOTP_WINDOW = 1             # akceptujemy kod poprzedni i nastepny (rozjazd zegara telefonu)
MAX_FAILED_ATTEMPTS = 5
LOCKOUT = timedelta(minutes=15)
RECOVERY_CODE_COUNT = 10
# Bez znakow latwych do pomylenia (0/O, 1/I/L). 10 znakow z 31 to ok. 49 bitow losowosci.
_RECOVERY_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
_RECOVERY_LENGTH = 10


# --- Klucz 2FA -----------------------------------------------------------
# Osobny klucz (TWO_FACTOR_KEY), a nie SECRET_KEY: zmiana klucza sesji nie psuje
# wtedy 2FA, a sam wyciek bazy (np. kopii zapasowej) nie ujawnia sekretow TOTP.

def _fernet() -> Fernet:
    return Fernet(current_app.config["TWO_FACTOR_KEY"])


def _recovery_hmac_key() -> bytes:
    # Klucz HMAC wyprowadzony z klucza 2FA, zeby nie uzywac jednego klucza do dwoch celow.
    return hashlib.sha256(b"recovery-codes:" + current_app.config["TWO_FACTOR_KEY"].encode()).digest()


def _encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def _decrypt(token: str) -> str | None:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken:
        current_app.logger.error("Nie mozna odszyfrowac sekretu TOTP (zly TWO_FACTOR_KEY?)")
        return None


# --- Wlaczanie -----------------------------------------------------------

def start_setup(user: User) -> None:
    """Losuje sekret dla nowej konfiguracji. Sekret dziala dopiero po potwierdzeniu kodem."""
    if user.totp_secret is None:
        user.totp_secret = _encrypt(pyotp.random_base32())   # 160 bitow losowosci
        user.totp_last_step = None


def provisioning_uri(user: User) -> str:
    secret = _decrypt(user.totp_secret)
    return pyotp.TOTP(secret, interval=TOTP_INTERVAL).provisioning_uri(name=user.email, issuer_name=ISSUER)


def plain_secret(user: User) -> str:
    """Sekret do recznego wpisania w aplikacji, w grupach po 4 znaki."""
    secret = _decrypt(user.totp_secret) or ""
    return " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))


def qr_svg(user: User) -> bytes:
    image = qrcode.make(provisioning_uri(user), image_factory=qrcode.image.svg.SvgPathImage, box_size=8)
    buffer = io.BytesIO()
    image.save(buffer)
    return buffer.getvalue()


def confirm_setup(user: User, code: str) -> list[str] | None:
    """Wlacza 2FA, jesli kod z aplikacji jest poprawny. Zwraca nowe kody zapasowe."""
    if user.two_factor_enabled or user.totp_secret is None:
        return None
    if not _check_totp(user, code):
        return None
    user.two_factor_enabled = True
    user.two_factor_failed_attempts = 0
    user.two_factor_locked_until = None
    return regenerate_recovery_codes(user)


def disable(user: User) -> None:
    user.two_factor_enabled = False
    user.totp_secret = None
    user.totp_last_step = None
    user.two_factor_failed_attempts = 0
    user.two_factor_locked_until = None
    db.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))


# --- Sprawdzanie kodow ---------------------------------------------------

def _normalize(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def _check_totp(user: User, code: str) -> bool:
    """Kod TOTP z tolerancja +/- jednego okna. Kazdy kod dziala tylko raz (ochrona przed
    ponownym uzyciem podejrzanego kodu): zapamietujemy numer ostatnio uzytego okna."""
    code = _normalize(code)
    if len(code) != 6 or not code.isdigit() or user.totp_secret is None:
        return False
    secret = _decrypt(user.totp_secret)
    if secret is None:
        return False
    totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
    current_step = int(time.time()) // TOTP_INTERVAL
    for step in range(current_step - TOTP_WINDOW, current_step + TOTP_WINDOW + 1):
        if user.totp_last_step is not None and step <= user.totp_last_step:
            continue
        if hmac.compare_digest(totp.at(step * TOTP_INTERVAL), code):
            user.totp_last_step = step
            return True
    return False


def _recovery_digest(user_id: int, code: str) -> str:
    return hmac.new(_recovery_hmac_key(), f"{user_id}:{code}".encode(), hashlib.sha256).hexdigest()


def _use_recovery_code(user: User, code: str) -> bool:
    code = _normalize(code)
    if len(code) != _RECOVERY_LENGTH:
        return False
    record = db.session.scalar(
        select(RecoveryCode).where(
            RecoveryCode.user_id == user.id,
            RecoveryCode.code_hash == _recovery_digest(user.id, code),
            RecoveryCode.used_at.is_(None),
        )
    )
    if record is None:
        return False
    record.used_at = utcnow()
    return True


def is_locked(user: User) -> bool:
    locked_until = as_utc(user.two_factor_locked_until)
    return locked_until is not None and locked_until > utcnow()


def verify(user: User, code: str) -> str | None:
    """Sprawdza kod z aplikacji albo kod zapasowy.

    Zwraca "totp" albo "recovery_code" (sposob, ktorym sie udalo) lub None przy bledzie.

    Po 5 bledach z rzedu drugi krok jest blokowany na 15 minut. Licznik jest wspolny
    dla logowania, resetu hasla i wylaczania 2FA, wiec nie da sie go obejsc zmiana strony.
    """
    # Blokada wiersza (SELECT ... FOR UPDATE) do konca transakcji: rownolegle zadania
    # czekaja na siebie, wiec nie da sie obejsc limitu prob ani uzyc tego samego kodu dwa razy.
    db.session.refresh(user, with_for_update=True)
    if not user.two_factor_enabled or is_locked(user):
        return None
    method = "totp" if _check_totp(user, code) else "recovery_code" if _use_recovery_code(user, code) else None
    if method is not None:
        user.two_factor_failed_attempts = 0
        user.two_factor_locked_until = None
        if method == "recovery_code":
            audit.security_event("two_factor_recovery_code_used", user_id=user.id)
        return method
    user.two_factor_failed_attempts += 1
    audit.warning("two_factor_failed", user_id=user.id, attempt=user.two_factor_failed_attempts)
    if user.two_factor_failed_attempts >= MAX_FAILED_ATTEMPTS:
        user.two_factor_failed_attempts = 0
        user.two_factor_locked_until = utcnow() + LOCKOUT
        audit.warning("two_factor_locked", user_id=user.id, minutes=int(LOCKOUT.total_seconds() // 60))
    return None


# --- Kody zapasowe -------------------------------------------------------

def _format_recovery(code: str) -> str:
    return f"{code[:5]}-{code[5:]}"


def regenerate_recovery_codes(user: User) -> list[str]:
    """Usuwa stare kody i tworzy nowe. W bazie zostaja tylko skroty HMAC-SHA256."""
    db.session.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = [
        "".join(secrets.choice(_RECOVERY_ALPHABET) for _ in range(_RECOVERY_LENGTH))
        for _ in range(RECOVERY_CODE_COUNT)
    ]
    db.session.add_all(
        RecoveryCode(user_id=user.id, code_hash=_recovery_digest(user.id, code)) for code in codes
    )
    return [_format_recovery(code) for code in codes]


def remaining_recovery_codes(user: User) -> int:
    return len(
        db.session.scalars(
            select(RecoveryCode.id).where(RecoveryCode.user_id == user.id, RecoveryCode.used_at.is_(None))
        ).all()
    )
