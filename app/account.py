from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError

from . import email_code
from .extensions import db
from .forms import DisableTwoFactorForm, SendCodeForm, TwoFactorForm, UsernameForm
from .security import verify_password
from .usernames import TAKEN_MESSAGE, username_taken

bp = Blueprint("account", __name__, url_prefix="/account")


@bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
def two_factor_setup():
    """Wlaczenie 2FA wymaga podania kodu wyslanego na adres konta, co potwierdza dostep do skrzynki."""
    if current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    form = TwoFactorForm()
    if form.validate_on_submit():
        ok = email_code.verify(current_user, form.code.data)
        if ok:
            current_user.two_factor_enabled = True
        db.session.commit()
        if ok:
            flash("Weryfikacja dwuetapowa jest włączona.", "success")
            return redirect(url_for("main.dashboard"))
        form.code.errors.append("Nieprawidłowy albo nieaktualny kod.")

    return (
        render_template(
            "two_factor_setup.html",
            form=form,
            send_form=SendCodeForm(),
            code_active=email_code.is_active(current_user),
        ),
        400 if form.errors else 200,
    )


@bp.route("/2fa/send", methods=["POST"])
@login_required
def two_factor_send():
    if current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    if SendCodeForm().validate_on_submit():
        if not email_code.can_send(current_user):
            flash("Nowy kod możesz wysłać za minutę.", "error")
        elif email_code.issue(current_user):
            flash(f"Wysłaliśmy kod na adres {current_user.email}.", "success")
        else:
            flash("Nie udało się wysłać kodu. Spróbuj ponownie za chwilę.", "error")
        db.session.commit()
    return redirect(url_for("account.two_factor_setup"))


@bp.route("/2fa/disable", methods=["GET", "POST"])
@login_required
def two_factor_disable():
    if not current_user.two_factor_enabled:
        return redirect(url_for("main.dashboard"))

    form = DisableTwoFactorForm()
    if form.validate_on_submit():
        if verify_password(current_user.password_hash, form.password.data):
            current_user.two_factor_enabled = False
            email_code.clear(current_user)
            db.session.commit()
            flash("Weryfikacja dwuetapowa jest wyłączona.", "success")
            return redirect(url_for("main.dashboard"))
        flash("Nieprawidłowe hasło.", "error")
        return render_template("two_factor_disable.html", form=form), 401

    return render_template("two_factor_disable.html", form=form), 400 if form.errors else 200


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
