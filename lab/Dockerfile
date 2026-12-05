# ONE image for every lab client role. Benign workstation and malicious implant
# run from this same image with the same libraries, so their packet- and TLS-level
# fingerprints are identical. The only difference between classes is behavior.
# This is what stops the model from learning "which generator" instead of "malicious".
FROM python:3.11-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir httpx dnspython fastapi uvicorn dnslib
# Self-signed cert shared by the lab servers; clients use verify=False.
RUN openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout /app/key.pem -out /app/cert.pem -subj "/CN=lab"
COPY common ./common
COPY roles ./roles
# role chosen by command in docker-compose.yml, e.g. python -m roles.implant
