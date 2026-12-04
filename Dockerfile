FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_APP=wsgi

WORKDIR /srv

# Aktualizacje bezpieczenstwa pakietow systemowych. Skaner Trivy w pipeline CI/CD
# odrzuca obraz z podatnosciami HIGH/CRITICAL, dla ktorych jest juz poprawka.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# Po instalacji usuwamy pip: dzialajacy kontener go nie potrzebuje, a jego wbudowane
# biblioteki (urllib3, msgpack, setuptools) mialy znane podatnosci.
RUN pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y pip

COPY app ./app
COPY migrations ./migrations
COPY wsgi.py .

# Aplikacja nie dziala jako root.
RUN useradd --system --no-create-home appuser
USER appuser

# Liczba procesow Gunicorna; w Azure mozna ja zmienic zmienna WEB_CONCURRENCY
# bez przebudowy obrazu (np. przy wiekszym planie App Service).
ENV WEB_CONCURRENCY=2

EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "wsgi:app"]
