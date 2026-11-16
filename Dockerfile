FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FLASK_APP=wsgi

WORKDIR /srv

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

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
