from flask import jsonify, render_template, request
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from flask_login import current_user

from . import audit
from .extensions import db

_MESSAGES = {
    403: ("Brak dostępu", "Nie masz uprawnień do tej strony."),
    404: ("Nie znaleziono strony", "Sprawdź adres albo wróć na stronę główną."),
    405: ("Niedozwolona operacja", "Tej strony nie można otworzyć w ten sposób."),
    413: ("Za dużo danych", "Wysłana treść jest zbyt duża."),
    429: ("Zbyt wiele żądań", "Odczekaj chwilę i spróbuj ponownie."),
}


def _user_id():
    return current_user.id if current_user and current_user.is_authenticated else None


def _api_request() -> bool:
    return request.path.startswith("/api/")


def _json_error(status: int, message: str):
    response = jsonify(error={"code": f"http_{status}", "message": message})
    response.status_code = status
    return response


def register_error_handlers(app):
    @app.errorhandler(CSRFError)
    def csrf_error(error):
        audit.warning("csrf_failed", user_id=_user_id(), reason=error.description)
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
        if error.code in (403, 413):
            audit.warning("http_" + str(error.code), user_id=_user_id())
        title, message = _MESSAGES.get(
            error.code, ("Coś poszło nie tak", "Nie udało się obsłużyć tego żądania.")
        )
        if _api_request():
            return _json_error(error.code, message)
        return render_template("error.html", title=title, message=message), error.code

    @app.errorhandler(Exception)
    def unexpected_error(error):
        # Uzytkownik widzi ogolny komunikat; pelny blad jest tylko w logach serwera.
        db.session.rollback()
        app.logger.exception("Nieobsluzony blad")
        if _api_request():
            return _json_error(500, "Wystąpił nieoczekiwany błąd. Spróbuj ponownie za chwilę.")
        return (
            render_template(
                "error.html",
                title="Błąd serwera",
                message="Wystąpił nieoczekiwany błąd. Spróbuj ponownie za chwilę.",
            ),
            500,
        )
