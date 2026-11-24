"""Polecenia administracyjne uruchamiane przez `flask <polecenie>`."""
import os

import click
from flask import Flask
from psycopg import sql

from .extensions import db


def register_cli(app: Flask) -> None:
    @app.cli.command("bootstrap-db")
    def bootstrap_db():
        """Tworzy albo aktualizuje konto aplikacji w bazie (odpowiednik db/init/app-user.psql).

        Uruchamiane z konta administratora bazy, przed `flask db upgrade`. Potrzebne w Azure,
        gdzie zarzadzany PostgreSQL nie wykonuje skryptow z db/init, a obraz aplikacji
        nie zawiera psql. Mozna je uruchamiac wielokrotnie: przy kolejnym uruchomieniu
        tylko ustawia haslo z APP_DB_PASSWORD i ponawia uprawnienia.

        Zmienne: APP_DB_USER, APP_DB_PASSWORD (konto aplikacji), DB_* (administrator).
        """
        app_user = os.environ["APP_DB_USER"]
        app_password = os.environ["APP_DB_PASSWORD"]
        if app_user == db.engine.url.username:
            raise click.ClickException("APP_DB_USER nie moze byc kontem administratora.")

        # psycopg.sql bezpiecznie sklada nazwy i hasla w poleceniach DDL,
        # w ktorych nie mozna uzyc zwyklych parametrow zapytania.
        user = sql.Identifier(app_user)
        password = sql.Literal(app_password)
        raw = db.engine.raw_connection()
        try:
            with raw.driver_connection.cursor() as cur:
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (app_user,))
                exists = cur.fetchone() is not None
                verb = "ALTER" if exists else "CREATE"
                cur.execute(sql.SQL(verb + " ROLE {} LOGIN PASSWORD {}").format(user, password))
                cur.execute("SELECT current_database()")
                database = sql.Identifier(cur.fetchone()[0])
                for statement in (
                    "GRANT CONNECT ON DATABASE {db} TO {user}",
                    "GRANT USAGE ON SCHEMA public TO {user}",
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {user}",
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {user}",
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {user}",
                    "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {user}",
                ):
                    cur.execute(sql.SQL(statement).format(db=database, user=user))
            raw.commit()
        finally:
            raw.close()
        click.echo(f"Konto {app_user}: {'zaktualizowane' if exists else 'utworzone'}.")
