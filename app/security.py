from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# Argon2id z domyslnymi parametrami biblioteki; sol jest losowana dla kazdego hasla.
_hasher = PasswordHasher()

# Hash losowego ciagu. Porownujemy z nim, gdy konto nie istnieje, zeby czas
# odpowiedzi nie zdradzal, czy dany email jest zarejestrowany.
_DUMMY_HASH = _hasher.hash("nieuzywane-haslo-zastepcze")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
