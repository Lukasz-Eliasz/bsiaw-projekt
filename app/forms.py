import html
import re

import bleach
from flask_wtf import FlaskForm
from wtforms import (
    EmailField,
    HiddenField,
    PasswordField,
    SelectField,
    StringField,
    SubmitField,
    TextAreaField,
)
from wtforms.validators import DataRequired, Email, EqualTo, Length, Optional, Regexp, ValidationError

from .password_policy import password_problem

# FlaskForm dodaje do kazdego formularza token CSRF i sprawdza go po stronie serwera.

PASSWORD_MIN = 12
PASSWORD_MAX = 128  # gorny limit chroni przed hashowaniem bardzo dlugich danych

RECIPE_TITLE_MIN = 5
RECIPE_TITLE_MAX = 120
RECIPE_CONTENT_MIN = 20
RECIPE_CONTENT_MAX = 5000
COMMENT_CONTENT_MIN = 3
COMMENT_CONTENT_MAX = 1000
MAX_SANITIZE_BUFFER = 10000  # chroni serwer przed przetwarzaniem ogromnych tekstow

RECIPE_CATEGORIES = [
    ("Śniadania", "Śniadania"),
    ("Obiady", "Obiady"),
    ("Zupy", "Zupy"),
    ("Desery i wypieki", "Desery i wypieki"),
    ("Przekąski", "Przekąski"),
    ("Kolacje", "Kolacje"),
]

_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style)\b[^>]*>.*?</\1>", flags=re.IGNORECASE | re.DOTALL
)


def _strip(value):
    return value.strip() if isinstance(value, str) else value


def sanitize_text(value):
    """Usuwa zlosliwe skrypty oraz wszystkie znaczniki HTML przy pomocy biblioteki bleach."""
    if not isinstance(value, str):
        return value
    # Ograniczenie bufora przed uruchomieniem regexu i parsera HTML (ochrona przed ReDoS/DoS)
    if len(value) > MAX_SANITIZE_BUFFER:
        value = value[:MAX_SANITIZE_BUFFER]
    without_scripts = _SCRIPT_STYLE_RE.sub("", value)
    cleaned = bleach.clean(without_scripts, tags=[], attributes={}, strip=True)
    # Przywracamy bezpieczne znaki interpunkcyjne, ale trwale usuwamy nawiasy katowe < i >
    cleaned = (
        cleaned.replace("&amp;", "&")
        .replace("&quot;", '"')
        .replace("&#x27;", "'")
        .replace("&lt;", "")
        .replace("&gt;", "")
    )
    return html.unescape(cleaned).replace("<", "").replace(">", "").strip()


USERNAME_MIN = 3
USERNAME_MAX = 30
# Tylko litery bez polskich znakow, cyfry oraz _ . - (na poczatku litera lub cyfra).
# Ograniczony zestaw znakow utrudnia podszywanie sie pod innych znakami wygladajacymi
# tak samo (np. cyrylickie "а" zamiast lacinskiego "a").
USERNAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]*$"
# Nazwy, ktore mogly by sugerowac konto administracyjne.
RESERVED_USERNAMES = {
    "admin", "administrator", "administracja", "root", "moderator", "mod",
    "support", "pomoc", "system", "bsiaw", "forum", "anonim",
}


def _not_reserved(form, field):
    if field.data and field.data.lower() in RESERVED_USERNAMES:
        raise ValidationError("Ta nazwa jest zarezerwowana. Wybierz inną.")


def _username_field():
    return StringField(
        "Nazwa użytkownika",
        description="Widoczna dla innych przy Twoich przepisach i komentarzach. Adres e-mail pozostaje prywatny.",
        validators=[
            DataRequired(message="Podaj nazwę użytkownika."),
            Length(
                min=USERNAME_MIN,
                max=USERNAME_MAX,
                message=f"Nazwa musi mieć od {USERNAME_MIN} do {USERNAME_MAX} znaków.",
            ),
            Regexp(
                USERNAME_PATTERN,
                message="Dozwolone są litery bez polskich znaków, cyfry oraz _ . - (na początku litera lub cyfra).",
            ),
            _not_reserved,
        ],
        filters=[_strip],
    )


class _PasswordPolicyMixin:
    """Nowe haslo musi przejsc polityke hasel (app/password_policy.py).

    Formularz rejestracji bierze e-mail i nazwe z wlasnych pol; przy resecie i zmianie
    hasla widok ustawia je z konta (policy_email, policy_username) przed walidacja.
    """

    policy_email: str | None = None
    policy_username: str | None = None

    def _policy_inputs(self) -> tuple[str | None, str | None]:
        return self.policy_email, self.policy_username

    def validate_password(self, field):
        if field.errors or not field.data:
            return  # najpierw dlugosc; jeden komunikat naraz
        email, username = self._policy_inputs()
        problem = password_problem(field.data, email=email, username=username)
        if problem:
            raise ValidationError(problem)


class RegisterForm(_PasswordPolicyMixin, FlaskForm):
    username = _username_field()
    email = EmailField(
        "Adres e-mail",
        validators=[
            DataRequired(message="Podaj adres e-mail."),
            Email(message="To nie wygląda na poprawny adres e-mail."),
            Length(max=254, message="Adres e-mail jest za długi."),
        ],
        filters=[_strip],
    )
    password = PasswordField(
        "Hasło",
        validators=[
            DataRequired(message="Podaj hasło."),
            Length(
                min=PASSWORD_MIN,
                max=PASSWORD_MAX,
                message=f"Hasło musi mieć od {PASSWORD_MIN} do {PASSWORD_MAX} znaków.",
            ),
        ],
    )
    confirm = PasswordField(
        "Powtórz hasło",
        validators=[
            DataRequired(message="Powtórz hasło."),
            EqualTo("password", message="Hasła nie są takie same."),
        ],
    )
    submit = SubmitField("Zarejestruj się")

    def _policy_inputs(self):
        return self.email.data, self.username.data


class UsernameForm(FlaskForm):
    username = _username_field()
    submit = SubmitField("Zapisz nazwę")


class LoginForm(FlaskForm):
    email = EmailField(
        "Adres e-mail",
        validators=[DataRequired(message="Podaj adres e-mail."), Length(max=254)],
        filters=[_strip],
    )
    password = PasswordField(
        "Hasło",
        validators=[DataRequired(message="Podaj hasło."), Length(max=PASSWORD_MAX)],
    )
    submit = SubmitField("Zaloguj się")


class LogoutForm(FlaskForm):
    """Pusty formularz: wylogowanie idzie metoda POST z tokenem CSRF."""

    submit = SubmitField("Wyloguj się")


def _new_password_fields():
    password = PasswordField(
        "Nowe hasło",
        validators=[
            DataRequired(message="Podaj hasło."),
            Length(
                min=PASSWORD_MIN,
                max=PASSWORD_MAX,
                message=f"Hasło musi mieć od {PASSWORD_MIN} do {PASSWORD_MAX} znaków.",
            ),
        ],
    )
    confirm = PasswordField(
        "Powtórz nowe hasło",
        validators=[
            DataRequired(message="Powtórz hasło."),
            EqualTo("password", message="Hasła nie są takie same."),
        ],
    )
    return password, confirm


class ForgotPasswordForm(FlaskForm):
    email = EmailField(
        "Adres e-mail",
        validators=[
            DataRequired(message="Podaj adres e-mail."),
            Email(message="To nie wygląda na poprawny adres e-mail."),
            Length(max=254),
        ],
        filters=[_strip],
    )
    submit = SubmitField("Wyślij link do zmiany hasła")


def _two_factor_code_field():
    """Kod z aplikacji (6 cyfr) albo kod zapasowy (np. ABCDE-23456)."""
    return StringField(
        "Kod z aplikacji lub kod zapasowy",
        validators=[
            DataRequired(message="Podaj kod."),
            Length(max=20, message="Kod jest za długi."),
            Regexp(r"^[A-Za-z0-9\s-]+$", message="Kod może zawierać tylko cyfry, litery i myślnik."),
        ],
    )


class ResetPasswordForm(_PasswordPolicyMixin, FlaskForm):
    password, confirm = _new_password_fields()
    submit = SubmitField("Ustaw nowe hasło")


class ResetPasswordTwoFactorForm(ResetPasswordForm):
    """Reset hasla konta z wlaczonym 2FA: sam dostep do skrzynki nie wystarcza."""

    code = _two_factor_code_field()


class ChangePasswordForm(_PasswordPolicyMixin, FlaskForm):
    """Zmiana hasla zalogowanego uzytkownika: wymaga obecnego hasla."""

    current_password = PasswordField(
        "Obecne hasło",
        validators=[DataRequired(message="Podaj obecne hasło."), Length(max=PASSWORD_MAX)],
    )
    password, confirm = _new_password_fields()
    submit = SubmitField("Zmień hasło")


class ChangePasswordTwoFactorForm(ChangePasswordForm):
    """Przy wlaczonym 2FA dodatkowo kod: przejeta sesja nie wystarcza do zmiany hasla."""

    code = _two_factor_code_field()


class TwoFactorForm(FlaskForm):
    code = _two_factor_code_field()
    submit = SubmitField("Potwierdź")


class TotpSetupForm(FlaskForm):
    code = StringField(
        "Kod z aplikacji",
        validators=[
            DataRequired(message="Podaj kod."),
            Regexp(r"^\s*\d{3}\s?\d{3}\s*$", message="Kod składa się z 6 cyfr."),
        ],
    )
    submit = SubmitField("Włącz")


class DisableTwoFactorForm(FlaskForm):
    password = PasswordField(
        "Hasło", validators=[DataRequired(message="Podaj hasło."), Length(max=PASSWORD_MAX)]
    )
    code = _two_factor_code_field()
    submit = SubmitField("Wyłącz weryfikację dwuetapową")


class RecoveryCodesForm(FlaskForm):
    code = _two_factor_code_field()
    submit = SubmitField("Wygeneruj nowe kody")


class RecipeForm(FlaskForm):
    category = SelectField(
        "Kategoria",
        choices=RECIPE_CATEGORIES,
        validators=[DataRequired(message="Wybierz kategorię przepisu.")],
    )
    title = StringField(
        "Tytuł przepisu",
        validators=[
            DataRequired(message="Podaj tytuł przepisu."),
            Length(
                min=RECIPE_TITLE_MIN,
                max=RECIPE_TITLE_MAX,
                message=f"Tytuł musi mieć od {RECIPE_TITLE_MIN} do {RECIPE_TITLE_MAX} znaków.",
            ),
            Regexp(
                r"^[\w\sąćęłńóśźżĄĆĘŁŃÓŚŹŻ.,!?:;()\"'-]+$",
                message="Tytuł zawiera niedozwolone znaki specjalne.",
            ),
        ],
        filters=[sanitize_text],
    )
    content = TextAreaField(
        "Składniki i sposób przygotowania",
        validators=[
            DataRequired(message="Podaj treść przepisu."),
            Length(
                min=RECIPE_CONTENT_MIN,
                max=RECIPE_CONTENT_MAX,
                message=f"Przepis musi mieć od {RECIPE_CONTENT_MIN} do {RECIPE_CONTENT_MAX} znaków.",
            ),
        ],
        filters=[sanitize_text],
    )
    submit = SubmitField("Zapisz przepis")


class CommentForm(FlaskForm):
    parent_id = HiddenField(
        # Najwyzej 9 cyfr: wieksza liczba przekroczylaby typ integer w bazie (blad 500).
        validators=[Optional(), Regexp(r"^\d{1,9}$", message="Nieprawidłowy identyfikator.")]
    )
    content = TextAreaField(
        "Treść komentarza",
        validators=[
            DataRequired(message="Komentarz nie może być pusty."),
            Length(
                min=COMMENT_CONTENT_MIN,
                max=COMMENT_CONTENT_MAX,
                message=f"Komentarz musi mieć od {COMMENT_CONTENT_MIN} do {COMMENT_CONTENT_MAX} znaków.",
            ),
        ],
        filters=[sanitize_text],
    )
    submit = SubmitField("Dodaj komentarz")


class DeleteActionForm(FlaskForm):
    """Formularz usuwania zabezpieczony tokenem CSRF."""

    submit = SubmitField("Usuń")

ROLE_LABELS = {"user": "Użytkownik", "moderator": "Moderator", "admin": "Administrator"}


class RoleForm(FlaskForm):
    """Zmiana roli uzytkownika w panelu administratora. Tylko role z listy ROLES."""

    role = SelectField(
        "Rola",
        choices=list(ROLE_LABELS.items()),
        validators=[DataRequired(message="Wybierz rolę.")],
    )
    submit = SubmitField("Zapisz rolę")


class BlockForm(FlaskForm):
    """Blokowanie i odblokowanie konta: sam przycisk, chroniony tokenem CSRF."""

    submit = SubmitField("Zablokuj")
