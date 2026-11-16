"""Application Insights: liczba zadan, czasy odpowiedzi, bledy HTTP i wyjatki, logi aplikacji.

Wlacza sie samo, gdy jest ustawiona zmienna APPLICATIONINSIGHTS_CONNECTION_STRING
(w Azure ustawia ja App Service po podpieciu Application Insights). Lokalnie i w testach
nic nie jest wysylane.
"""
import os

from flask import Flask


def init_telemetry(app: Flask) -> None:
    connection_string = os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING", "").strip()
    if not connection_string or app.testing:
        return

    from azure.monitor.opentelemetry import configure_azure_monitor
    from opentelemetry.instrumentation.flask import FlaskInstrumentor

    configure_azure_monitor(
        connection_string=connection_string,
        # Logi z loggera "app" i jego dzieci (np. "app.security") trafiaja do tabeli traces.
        logger_name="app",
        # Flask instrumentujemy recznie ponizej, bo klasa Flask jest juz zaimportowana.
        instrumentation_options={"flask": {"enabled": False}},
    )
    # /health odpytuje co chwile Front Door i App Service; nie zasmiecamy nim statystyk.
    FlaskInstrumentor().instrument_app(app, excluded_urls="health,static")
