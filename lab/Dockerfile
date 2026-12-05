# ONE image for every lab client role. Benign workstation and malicious implant
# run from this same image with the same libraries, so their packet- and TLS-level
# fingerprints are identical. The only difference between classes is behavior.
# This is what stops the model from learning "which generator" instead of "malicious".
FROM python:3.11-slim
WORKDIR /app
RUN pip install --no-cache-dir httpx dnspython fastapi uvicorn dnslib
COPY common ./common
COPY roles ./roles
# role chosen by command in docker-compose.yml, e.g. python -m roles.implant
