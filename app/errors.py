from flask import render_template
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from .extensions import db

_MESSAGES = {
    403: ("Brak dostępu", "Nie masz uprawnień do tej strony."),
    404: ("Nie znaleziono strony", "Sprawdź adres albo wróć na stronę główną."),
    405: ("Niedozwolona operacja", "Tej strony nie można otworzyć w ten sposób."),
}


def register_error_handlers(app):
    @app.errorhandler(CSRFError)
    def csrf_error(error):
        return (
            render_template(
                "error.html",
                title="Formularz wygasł",
                message="Odśwież stronę i wyślij formularz jeszcze raz.",
            ),
            400,
        )

    @app.errorhandler(HTTPException)
    def http_error(error):
        title, message = _MESSAGES.get(
            error.code, ("Coś poszło nie tak", "Nie udało się obsłużyć tego żądania.")
        )
        return render_template("error.html", title=title, message=message), error.code

    @app.errorhandler(Exception)
    def unexpected_error(error):
        # Uzytkownik widzi ogolny komunikat; pelny blad jest tylko w logach serwera.
        db.session.rollback()
        app.logger.exception("Nieobsluzony blad")
        return (
            render_template(
                "error.html",
                title="Błąd serwera",
                message="Wystąpił nieoczekiwany błąd. Spróbuj ponownie za chwilę.",
            ),
            500,
        )
