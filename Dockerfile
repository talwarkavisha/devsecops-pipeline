# VULN-11: old, full-size base image with hundreds of known OS CVEs (Trivy image scan)
FROM python:3.7

# VULN-12: secret baked into the image as an environment variable (Checkov + Gitleaks)
ENV DB_PASSWORD="Adm1n@CampusDB#2024"

WORKDIR /app
COPY app/ /app/
RUN pip install -r requirements.txt

EXPOSE 5000

# VULN-13: no USER instruction -> container runs as root (Checkov)
# VULN-14: no HEALTHCHECK instruction (Checkov)
CMD ["python", "app.py"]
