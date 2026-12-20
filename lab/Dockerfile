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
