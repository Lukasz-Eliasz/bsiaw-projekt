"""Wejscie z linku na obcej stronie przy ciasteczku sesji SameSite=Strict.

Ciasteczko Strict nie jest dolaczane nawet do zwyklego klikniecia linku na innej stronie
(Discord, poczta w przegladarce, wyszukiwarka). Bez obslugi tego przypadku zalogowany
uzytkownik zobaczylby strone jak niezalogowany, a odpowiedz (np. przekierowanie na
/login z komunikatem) ustawilaby nowe, puste ciasteczko i naprawde by go wylogowala.

Dlatego przy nawigacji z obcej strony (naglowki Fetch Metadata wysylane przez
przegladarke: Sec-Fetch-Site: cross-site, Sec-Fetch-Mode: navigate) odpowiadamy krotka
strona, ktora od razu przeladowuje ten sam adres (meta refresh, bez JavaScriptu, wiec
CSP pozostaje bez zmian). Drugie zadanie wychodzi juz z naszej strony, wiec przegladarka
dolacza ciasteczko. Odpowiedz nie zmienia sesji, wiec niczego nie nadpisuje.

Dotyczy tylko GET. Zadanie POST z obcej strony i tak odrzuca ochrona CSRF.
"""
from flask import Flask, request

_PAGE = """<!doctype html>
<html lang="pl">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="0">
<meta name="robots" content="noindex">
<title>Przekierowanie</title>
</head>
<body><p>Trwa przekierowanie. Jeśli strona się nie otworzy, <a href="">kliknij tutaj</a>.</p></body>
</html>
"""


def _cross_site_navigation() -> bool:
    return (
        request.method == "GET"
        and request.headers.get("Sec-Fetch-Site") == "cross-site"
        and request.headers.get("Sec-Fetch-Mode") == "navigate"
    )


def register_samesite_bounce(app: Flask) -> None:
    @app.before_request
    def bounce_cross_site_navigation():
        if request.endpoint in (None, "static", "main.health"):
            return None
        if not _cross_site_navigation():
            return None
        return _PAGE, 200, {"Content-Type": "text/html; charset=utf-8"}
