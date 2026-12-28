FROM docker:29-cli@sha256:34507eb5069d8be82c95dd3b6987d4250fd5fee49b82e2509b7d7a7030740d6d AS docker_cli
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
COPY --from=docker_cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker_cli /usr/local/libexec/docker/cli-plugins/docker-buildx /usr/local/libexec/docker/cli-plugins/docker-buildx

# Install system dependencies required by BakeX
# - curl/git for downloading things
# - openssh-client and sshpass for Ansible to connect to dynamically provisioned hosts
# - ansible/ansible-core for the hardening engine
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    openssh-client \
    sshpass \
    ansible qemu-system-x86 qemu-utils genisoimage \
    && rm -rf /var/lib/apt/lists/*

# Install uv for fast python dependency management
RUN curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR="/usr/local/bin" sh
ENV PATH="/usr/local/bin:$PATH"

WORKDIR /app

# Copy dependency definition files first for layer caching.
# profiles/templates and plugins/catalog are hatch force-includes, so the
# build backend requires them present even for this dependency-only layer;
# they're small and change rarely, so caching is preserved.
COPY pyproject.toml README.md ./
COPY profiles/templates ./profiles/templates
COPY plugins/catalog ./plugins/catalog
COPY plugins/providers ./plugins/providers
COPY bakex ./bakex

# We install all provider plugins (aws, gcp, azure, linode, do, proxmox) by default 
# to make the Docker container batteries-included.
# 'uv pip install --system' avoids virtualenv inside Docker
RUN uv pip install --system -e .[all-providers]

# Copy the rest of the application code
COPY . .

# OpenSSH requires a passwd entry for the UID used by the build Jobs.
RUN groupadd --gid 1000 bakex && useradd --uid 1000 --gid 1000 --create-home bakex

# Set environment variables
ENV PYTHONUNBUFFERED=1

# Expose the default Uvicorn port
EXPOSE 8000

# Start the BakeX server natively
CMD ["uvicorn", "bakex.main:app", "--host", "0.0.0.0", "--port", "8000"]
