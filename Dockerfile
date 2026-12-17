# PLANTED VULN-6: this Dockerfile is insecure on purpose.
#   - Old, full-size base image (python:3.9 on Debian bullseye) = lots of OS CVEs
#   - Base image pinned by tag, not digest, so it can change under you
#   - No USER line, so the app runs as root inside the container
#   - No HEALTHCHECK
# Trivy (Phase 3) and Checkov (Phase 2) should flag these. You fix them in Phase 3.
FROM python:3.9-bullseye

WORKDIR /srv

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY app/ app/

EXPOSE 5000

CMD ["python", "-m", "app.app"]
