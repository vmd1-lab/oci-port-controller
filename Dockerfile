FROM python:3.11-slim@sha256:0a236bf8f0b6013383df04d1cd02cb0abe5fbfa1a7012141d7ff9202b7cb30a6
LABEL org.opencontainers.image.source="https://github.com/vmd1/homelab" \
      org.opencontainers.image.description="OCI port rule controller"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
# openssh-client: the controller reconciles host firewalls over SSH. The key is mounted 0600 root-owned, so this
# image keeps running as root.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY controller.py .
CMD ["python", "/app/controller.py"]
