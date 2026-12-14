"""Polityka hasel: odrzucamy hasla latwe do odgadniecia.

Sama dlugosc (PASSWORD_MIN = 12) nie wystarcza: "password1234" czy "qwertyuiop12"
maja 12 znakow, a sa na kazdej liscie popularnych hasel. Dlatego kazde nowe haslo
(rejestracja, reset, zmiana) sprawdza zxcvbn (Dropbox, licencja MIT): szacuje liczbe
prob potrzebnych do odgadniecia hasla, rozpoznajac m.in.

- popularne hasla i slowa ze slownikow (takze z podmianami typu a -> @),
- uklady klawiatury (qwerty, zaq12wsx), powtorzenia (aaaa) i ciagi (1234, abcd),
- daty i lata,
- dane uzytkownika i serwisu (e-mail, nazwa, nazwa forum) - przekazywane jako user_inputs.

Wymagamy oceny 4, czyli co najmniej 10^10 prob. Zgodnie z NIST SP 800-63B nie wymagamy
okresowej zmiany hasla ani sztywnych regul typu "duza litera + cyfra + znak specjalny":
dluga fraza z kilku slow jest lepsza niz "Haslo123!".
"""
import re

from zxcvbn import zxcvbn

MIN_SCORE = 4
# zxcvbn analizuje tylko poczatek hasla: biblioteka odrzuca wyjatkiem dluzsze teksty
# (max_length=72, ochrona przed spowalnianiem serwera), a my dopuszczamy hasla do
# 128 znakow (PASSWORD_MAX). Dluzszy tekst dalby blad 500 - wykryl to skan ZAP w CI.
_ANALYZED_CHARS = 72
# Slowa zwiazane z serwisem, ktorych nie powinno byc w hasle.
_SITE_WORDS = ("forum", "gastronomiczne", "forumgastronomiczne", "przepis", "przepisy", "kuchnia", "haslo", "hasło")

TOO_WEAK = (
    "Hasło jest zbyt łatwe do odgadnięcia (np. popularne hasło, słowo ze słownika, "
    "układ klawiatury, powtórzenia albo ciąg znaków). Użyj dłuższej frazy z kilku "
    "niepowiązanych słów."
)
CONTAINS_PERSONAL = "Hasło nie może zawierać Twojej nazwy użytkownika ani adresu e-mail."


def _personal_parts(email: str | None, username: str | None) -> list[str]:
    parts = []
    if username:
        parts.append(username.lower())
    if email:
        email = email.lower()
        parts.append(email)
        local = email.split("@", 1)[0]
        parts.append(local)
        # jan.kowalski -> jan, kowalski
        parts.extend(re.split(r"[._+-]+", local))
    # Bardzo krotkie fragmenty (np. "jan") moga wystepowac w zwyklych slowach.
    return sorted({part for part in parts if len(part) >= 4}, key=len, reverse=True)


def password_problem(password: str, email: str | None = None, username: str | None = None) -> str | None:
    """Komunikat dla uzytkownika, gdy haslo jest za slabe; None, gdy jest w porzadku."""
    lowered = password.lower()
    personal = _personal_parts(email, username)
    if any(part in lowered for part in personal):
        return CONTAINS_PERSONAL

    result = zxcvbn(password[:_ANALYZED_CHARS], user_inputs=[*personal, *_SITE_WORDS])
    if result["score"] < MIN_SCORE:
        return TOO_WEAK
    return None
