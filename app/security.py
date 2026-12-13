"""Hashowanie hasel: Argon2id z sola i pieprzem.

- Sol: losowa dla kazdego hasla, zapisana w hashu (robi to Argon2). Te same hasla
  maja rozne hashe, a gotowe tablice (rainbow tables) sa bezuzyteczne.
- Pieprz (PASSWORD_PEPPER): jeden tajny klucz aplikacji, trzymany w Key Vault, nigdy
  w bazie. Haslo najpierw przechodzi przez HMAC-SHA256 z pieprzem, potem przez Argon2id.
  Wykradziona sama baza (np. z kopii zapasowej albo przez SQL injection) nie wystarcza
  do lamania hasel slownikiem: bez pieprzu nie da sie policzyc zadnego hashu.

Format zapisu:
- "$pepper-v1$argon2id$v=19$..." - haslo z pieprzem w wersji 1,
- "$argon2id$v=19$..."           - starsze haslo bez pieprzu; przy najblizszym udanym
                                   logowaniu jest przeliczane z pieprzem (needs_rehash).
Numer wersji pozwala w przyszlosci zmienic pieprz bez blokowania istniejacych kont.

Utrata pieprzu oznacza, ze nikt nie zaloguje sie haslem (zostaje reset przez e-mail),
dlatego Key Vault ma ochrone przed usunieciem, a srodowisko.sh blokuje plan usuwajacy sekrety.
"""
import hashlib
import hmac

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from flask import current_app

# Argon2id z domyslnymi parametrami biblioteki; sol jest losowana dla kazdego hasla.
_hasher = PasswordHasher()

PEPPER_VERSION = "v1"
PEPPER_PREFIX = f"$pepper-{PEPPER_VERSION}"
PEPPER_MIN_LENGTH = 32

# Hash losowego ciagu. Porownujemy z nim, gdy konto nie istnieje, zeby czas
# odpowiedzi nie zdradzal, czy dany email jest zarejestrowany.
_DUMMY_HASH = _hasher.hash("nieuzywane-haslo-zastepcze")


def _pepper() -> bytes:
    pepper = current_app.config.get("PASSWORD_PEPPER") or ""
    if len(pepper) < PEPPER_MIN_LENGTH:
        raise RuntimeError(f"PASSWORD_PEPPER musi mieć co najmniej {PEPPER_MIN_LENGTH} znaków")
    return pepper.encode()


def _peppered(password: str) -> str:
    return hmac.new(_pepper(), password.encode(), hashlib.sha256).hexdigest()


def hash_password(password: str) -> str:
    return PEPPER_PREFIX + _hasher.hash(_peppered(password))


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        if password_hash is None:
            _hasher.verify(_DUMMY_HASH, _peppered(password))
            return False
        if password_hash.startswith(PEPPER_PREFIX + "$"):
            return _hasher.verify(password_hash[len(PEPPER_PREFIX):], _peppered(password))
        # Starsze haslo bez pieprzu (sprzed wprowadzenia PASSWORD_PEPPER).
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    """Czy po udanym logowaniu przeliczyc hash: brak pieprzu albo stare parametry Argon2."""
    if not password_hash.startswith(PEPPER_PREFIX + "$"):
        return True
    return _hasher.check_needs_rehash(password_hash[len(PEPPER_PREFIX):])
