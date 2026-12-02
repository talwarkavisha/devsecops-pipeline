# FIX-11: small, current base image (far fewer OS packages = far fewer CVEs)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/app/data

# Install the latest OS security patches: base images are published with
# packages that may already have fixes available (Trivy blocks those).
RUN apt-get update --error-on=any \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*

# FIX-13: create an unprivileged user to run the app
RUN useradd --create-home --uid 10001 appuser

WORKDIR /app
COPY app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app/ .
RUN mkdir -p /app/data && chown -R appuser:appuser /app/data

# FIX-12: no secrets in the image - SECRET_KEY is passed at run time:
#   docker run -e SECRET_KEY=... campusportal
USER appuser
EXPOSE 5000

# FIX-14: let the platform detect a broken container
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health')" || exit 1

# FIX-09: production server instead of Flask's debug server
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--preload", "--access-logfile", "-", "wsgi:app"]
