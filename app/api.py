"""API JSON dla frontendu (/api/v1): komentarze pod przepisami.

Zasady komunikacji frontend <-> API (instrukcja 7, punkty 1a i 2c):

1. Zrodlo zadania (CORS): API odpowiada tylko naszej stronie. Naglowek Origin musi byc
   wlasnym zrodlem strony (ta sama domena) albo byc na liscie CORS_ALLOWED_ORIGINS
   (domyslnie APP_BASE_URL); obce zrodlo dostaje 403,
   takze w zapytaniu wstepnym (preflight OPTIONS). Zadanie bez Origin, ale oznaczone przez
   przegladarke jako wyslane z innej strony (Sec-Fetch-Site), tez jest odrzucane.
   Nigdy nie odpowiadamy Access-Control-Allow-Origin: *.
2. Format: zadanie z trescia musi miec Content-Type: application/json (inaczej 415),
   a tresc musi byc obiektem JSON. Limit rozmiaru 64 KB (MAX_CONTENT_LENGTH, inaczej 413).
3. Schemat (pydantic, tryb strict): tylko znane pola (nieznane -> 400), wlasciwe typy bez
   automatycznej konwersji ("5" nie jest liczba), limity dlugosci i zakresow. Tresc
   przechodzi ta sama sanityzacje co w formularzach (bleach, bez znacznikow HTML).
4. Uwierzytelnienie i CSRF: sesja z ciasteczka (SameSite=Strict) oraz token CSRF
   w naglowku X-CSRFToken (sprawdza go Flask-WTF jak w formularzach).
5. Odpowiedzi: zawsze obiekt JSON (nie tablica), bledy w jednym formacie bez szczegolow
   technicznych i bez odsylania danych wejsciowych. Odrzucone zadania trafiaja do
   dziennika zdarzen bezpieczenstwa.
"""
from typing import Annotated

from flask import Blueprint, abort, current_app, jsonify, request, url_for
from flask_login import current_user
from flask_wtf.csrf import CSRFError
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from . import audit
from .extensions import csrf, db
from .forms import COMMENT_CONTENT_MAX, COMMENT_CONTENT_MIN, sanitize_text
from .forum import InvalidParent, create_comment, fetch_comments, is_rate_limited
from .models import Recipe, RecipeComment
from .permissions import can_delete, can_edit

bp = Blueprint("api", __name__, url_prefix="/api/v1")
# Token CSRF sprawdzamy sami w check_request, po kontroli zrodla i zalogowania,
# zeby kolejnosc kontroli byla stala, a blad mial format JSON.
csrf.exempt(bp)

ALLOWED_METHODS = "GET, POST"
ALLOWED_HEADERS = "Content-Type, X-CSRFToken"
PREFLIGHT_MAX_AGE = "600"
MAX_REPORTED_ERRORS = 10


# --- Schemat danych wejsciowych -------------------------------------------------

class CommentIn(BaseModel):
    """POST /api/v1/recipes/<id>/comments"""

    model_config = ConfigDict(extra="forbid", strict=True)

    # Dlugosc sprawdzamy po oczyszczeniu tresci (jak filtry w WTForms), limit na wejsciu
    # chroni przed przetwarzaniem bardzo dlugich tekstow.
    content: Annotated[str, Field(max_length=COMMENT_CONTENT_MAX * 2)]
    # Typ integer w PostgreSQL: wieksza liczba dalaby blad bazy.
    parent_id: Annotated[int, Field(ge=1, le=2_147_483_647)] | None = None

    @field_validator("content", mode="after")
    @classmethod
    def sanitize_and_check_length(cls, value: str) -> str:
        cleaned = sanitize_text(value)
        if not COMMENT_CONTENT_MIN <= len(cleaned) <= COMMENT_CONTENT_MAX:
            raise ValueError(f"Komentarz musi mieć od {COMMENT_CONTENT_MIN} do {COMMENT_CONTENT_MAX} znaków.")
        return cleaned


_ERROR_MESSAGES = {
    "extra_forbidden": "Nieznane pole.",
    "missing": "To pole jest wymagane.",
    "string_type": "Oczekiwano tekstu.",
    "int_type": "Oczekiwano liczby całkowitej.",
    "string_too_long": "Tekst jest za długi.",
    "greater_than_equal": "Nieprawidłowy identyfikator.",
    "less_than_equal": "Nieprawidłowy identyfikator.",
}


def _field_errors(error: ValidationError) -> dict[str, str]:
    """Komunikaty dla pol bez odsylania wartosci, ktore przyslal klient."""
    fields = {}
    for item in error.errors(include_input=False, include_url=False)[:MAX_REPORTED_ERRORS]:
        name = ".".join(str(part) for part in item["loc"])[:50] or "body"
        if item["type"] == "value_error":
            message = str(item["ctx"]["error"])
        else:
            message = _ERROR_MESSAGES.get(item["type"], "Nieprawidłowa wartość.")
        fields[name] = message
    return fields


# --- Wspolne odpowiedzi ----------------------------------------------------------

def api_error(status: int, code: str, message: str, **extra):
    response = jsonify(error={"code": code, "message": message, **extra})
    response.status_code = status
    return response


def _reject(status: int, code: str, message: str, event: str, **fields):
    audit.warning(event, user_id=current_user.id if current_user.is_authenticated else None, **fields)
    return api_error(status, code, message)


def allowed_origins() -> set[str]:
    configured = current_app.config.get("CORS_ALLOWED_ORIGINS") or current_app.config.get("APP_BASE_URL", "")
    return {origin.strip().rstrip("/").lower() for origin in configured.split(",") if origin.strip()}


def origin_allowed(origin: str) -> bool:
    """Wlasne zrodlo strony albo zrodlo z listy.

    Wlasne zrodlo (scheme://host, pod ktory przyszlo zadanie) jest zawsze dozwolone:
    przegladarka na obcej stronie nie podrobi ani Origin, ani Host, wiec takie zadanie
    naprawde pochodzi z naszej strony.
    """
    origin = origin.rstrip("/").lower()
    return origin == request.host_url.rstrip("/").lower() or origin in allowed_origins()


# --- Kontrola kazdego zadania do API ---------------------------------------------

@bp.before_request
def check_request():
    origin = request.headers.get("Origin")
    fetch_site = request.headers.get("Sec-Fetch-Site")

    # 1. Zrodlo zadania (CORS). Origin wysyla przegladarka i strona nie moze go podmienic.
    if origin is not None:
        if not origin_allowed(origin):
            return _reject(403, "origin_not_allowed", "Niedozwolone źródło żądania.",
                           "api_origin_denied", origin=origin[:100])
    elif fetch_site in ("cross-site", "same-site"):
        return _reject(403, "origin_not_allowed", "Niedozwolone źródło żądania.",
                       "api_origin_denied", fetch_site=fetch_site)

    # 2. Zapytanie wstepne (preflight) z dozwolonego zrodla.
    if request.method == "OPTIONS":
        response = current_app.response_class(status=204)
        response.headers["Access-Control-Allow-Methods"] = ALLOWED_METHODS
        response.headers["Access-Control-Allow-Headers"] = ALLOWED_HEADERS
        response.headers["Access-Control-Max-Age"] = PREFLIGHT_MAX_AGE
        return response

    # 3. Tylko zalogowani: 401 w JSON zamiast przekierowania na strone logowania.
    if not current_user.is_authenticated:
        return api_error(401, "unauthorized", "Zaloguj się, aby korzystać z API.")

    if request.method == "POST":
        # 4. Token CSRF z naglowka X-CSRFToken (ten sam mechanizm co w formularzach).
        try:
            if current_app.config.get("WTF_CSRF_ENABLED", True):
                csrf.protect()
        except CSRFError as error:
            return _reject(400, "csrf_failed", "Brak lub nieprawidłowy token CSRF. Odśwież stronę.",
                           "csrf_failed", reason=error.description)
        # 5. Format tresci zadania.
        if request.mimetype != "application/json":
            return _reject(415, "unsupported_media_type", "Wymagany Content-Type: application/json.",
                           "api_bad_content_type", content_type=request.mimetype[:100])
        if not isinstance(request.get_json(silent=True), dict):
            return _reject(400, "invalid_json", "Treść żądania musi być obiektem JSON.", "api_invalid_json")
    return None


@bp.after_request
def cors_headers(response):
    # Przegladarka moze zapamietac odpowiedz tylko dla tego samego Origin.
    response.headers.add("Vary", "Origin")
    origin = request.headers.get("Origin")
    if origin and origin_allowed(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"
    return response


# --- Komentarze --------------------------------------------------------------------

def _comment_json(comment: RecipeComment) -> dict:
    data = {
        "id": comment.id,
        "recipe_id": comment.recipe_id,
        "parent_id": comment.parent_id,
        "author": comment.author.username,
        "content": comment.content,
        "created_at": comment.created_at.isoformat(),
        "updated_at": comment.updated_at.isoformat() if comment.updated_at else None,
    }
    if can_edit(current_user, comment):
        data["edit_url"] = url_for("forum.edit_comment", comment_id=comment.id)
    if can_delete(current_user, comment):
        data["delete_url"] = url_for("forum.delete_comment", comment_id=comment.id)
    return data


def _recipe_or_404(recipe_id: int) -> Recipe:
    recipe = db.session.get(Recipe, recipe_id)
    if recipe is None:
        abort(404)
    return recipe


@bp.get("/recipes/<int:recipe_id>/comments")
def list_comments(recipe_id: int):
    recipe = _recipe_or_404(recipe_id)
    return jsonify(comments=[_comment_json(comment) for comment in fetch_comments(recipe.id)])


@bp.post("/recipes/<int:recipe_id>/comments")
def add_comment(recipe_id: int):
    recipe = _recipe_or_404(recipe_id)
    try:
        payload = CommentIn.model_validate(request.get_json())
    except ValidationError as error:
        fields = _field_errors(error)
        audit.warning("api_validation_failed", user_id=current_user.id, fields=sorted(fields))
        return api_error(400, "validation_error", "Nieprawidłowe dane.", fields=fields)

    if is_rate_limited(current_user.id):
        return api_error(429, "rate_limited", "Zbyt wiele komentarzy w krótkim czasie. Odczekaj chwilę.")
    try:
        comment = create_comment(recipe, payload.content, payload.parent_id)
    except InvalidParent:
        return api_error(400, "validation_error", "Nieprawidłowe dane.",
                         fields={"parent_id": "Nie można odpowiedzieć na ten komentarz."})
    response = jsonify(comment=_comment_json(comment))
    response.status_code = 201
    response.headers["Location"] = url_for("api.list_comments", recipe_id=recipe.id)
    return response
