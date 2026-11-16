from flask import Blueprint, abort, flash, make_response, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError

from . import audit, mail, two_factor
from .extensions import db
from .forms import DisableTwoFactorForm, RecoveryCodesForm, TotpSetupForm, UsernameForm
from .security import verify_password
from .usernames import TAKEN_MESSAGE, username_taken

bp = Blueprint("account", __name__, url_prefix="/account")

LOCKED_MESSAGE = "Zbyt wiele błędnych kodów. Spróbuj ponownie za 15 minut."


def _no_store(response):
    # Strony z sekretem TOTP i kodami zapasowymi nie moga trafic do cache przegladarki ani proxy.
    response.headers["Cache-Control"] = "no-store"
    return response


def _show_recovery_codes(codes: list[str], title: str):
    return _no_store(make_response(render_template("two_factor_recovery_codes.html", codes=codes, title=title)))


@bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def two_factor_setup():
    """Wlaczenie 2FA: skan kodu QR w aplikacji i potwierdzenie pierwszym kodem."""
    if current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    two_factor.start_setup(current_user)
    db.session.commit()

    form = TotpSetupForm()
    if form.validate_on_submit():
        codes = two_factor.confirm_setup(current_user, form.code.data)
        db.session.commit()
        if codes is not None:
            audit.security_event("two_factor_enabled", user_id=current_user.id)
            mail.send_security_notice(current_user.email, "Na Twoim koncie włączono weryfikację dwuetapową.")
            return _show_recovery_codes(codes, "Weryfikacja dwuetapowa jest włączona")
        form.code.errors.append("Nieprawidłowy kod. Sprawdź, czy zegar w telefonie jest ustawiony automatycznie.")

    response = make_response(
        render_template("two_factor_setup.html", form=form, secret=two_factor.plain_secret(current_user)),
        400 if form.errors else 200,
    )
    return _no_store(response)


@bp.get("/2fa/qr.svg")
@login_required
def two_factor_qr():
    # Obrazek z naszej domeny, a nie data: URI, wiec dziala z polityka CSP "default-src 'self'".
    if current_user.two_factor_enabled or current_user.totp_secret is None:
        abort(404)
    response = make_response(two_factor.qr_svg(current_user))
    response.mimetype = "image/svg+xml"
    return _no_store(response)


@bp.route("/2fa/disable", methods=["GET", "POST"])
@login_required
def two_factor_disable():
    if not current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    form = DisableTwoFactorForm()
    if form.validate_on_submit():
        if two_factor.is_locked(current_user):
            flash(LOCKED_MESSAGE, "error")
            return render_template("two_factor_disable.html", form=form), 429
        password_ok = verify_password(current_user.password_hash, form.password.data)
        # Kod sprawdzamy tylko przy poprawnym hasle, zeby nie zuzywac kodow zapasowych.
        code_ok = password_ok and two_factor.verify(current_user, form.code.data)
        if code_ok:
            two_factor.disable(current_user)
        db.session.commit()
        if not password_ok:
            audit.warning("two_factor_disable_bad_password", user_id=current_user.id)
        if code_ok:
            audit.security_event("two_factor_disabled", user_id=current_user.id)
            mail.send_security_notice(current_user.email, "Na Twoim koncie wyłączono weryfikację dwuetapową.")
            flash("Weryfikacja dwuetapowa jest wyłączona.", "success")
            return redirect(url_for("main.dashboard"))
        flash("Nieprawidłowe hasło lub kod.", "error")
        return render_template("two_factor_disable.html", form=form), 401

    return render_template("two_factor_disable.html", form=form), 400 if form.errors else 200


@bp.route("/2fa/recovery-codes", methods=["GET", "POST"])
@login_required
def recovery_codes():
    """Nowe kody zapasowe, np. gdy stare sie skonczyly. Stare przestaja dzialac."""
    if not current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    form = RecoveryCodesForm()
    if form.validate_on_submit():
        if two_factor.is_locked(current_user):
            flash(LOCKED_MESSAGE, "error")
            return render_template("two_factor_new_codes.html", form=form), 429
        ok = two_factor.verify(current_user, form.code.data)
        codes = two_factor.regenerate_recovery_codes(current_user) if ok else None
        db.session.commit()
        if codes is not None:
            audit.security_event("recovery_codes_regenerated", user_id=current_user.id)
            return _show_recovery_codes(codes, "Nowe kody zapasowe")
        flash("Nieprawidłowy kod.", "error")
        return render_template("two_factor_new_codes.html", form=form), 401

    return render_template("two_factor_new_codes.html", form=form), 400 if form.errors else 200


@bp.route("/username", methods=["GET", "POST"])
@login_required
def change_username():
    form = UsernameForm()
    if request.method == "GET":
        form.username.data = current_user.username

    if form.validate_on_submit():
        new_name = form.username.data
        if new_name == current_user.username:
            return redirect(url_for("main.dashboard"))
        if username_taken(new_name, exclude_user_id=current_user.id):
            form.username.errors.append(TAKEN_MESSAGE)
        else:
            current_user.username = new_name
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                form.username.errors.append(TAKEN_MESSAGE)
            else:
                flash("Nazwa użytkownika została zmieniona.", "success")
                return redirect(url_for("main.dashboard"))

    return render_template("account_username.html", form=form), 400 if form.errors else 200
