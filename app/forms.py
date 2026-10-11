from flask_wtf import FlaskForm
from wtforms import EmailField, PasswordField, SubmitField
from wtforms.validators import DataRequired, Email, EqualTo, Length

# FlaskForm dodaje do kazdego formularza token CSRF i sprawdza go po stronie serwera.

PASSWORD_MIN = 12
PASSWORD_MAX = 128   # gorny limit chroni przed hashowaniem bardzo dlugich danych


def _strip(value):
    return value.strip() if isinstance(value, str) else value


class RegisterForm(FlaskForm):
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
