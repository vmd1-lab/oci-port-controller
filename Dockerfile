FROM python:3.11-slim@sha256:cce12316475d7d56d605f76e1d811d0dc4e7227f2d4afd29951521264f504ff8
LABEL org.opencontainers.image.source="https://github.com/vmd1-lab/oci-port-controller" \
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
