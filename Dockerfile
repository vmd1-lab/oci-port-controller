FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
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
