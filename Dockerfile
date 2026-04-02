# Dockerfile for OVERWATCH Platform
FROM python:3.12-slim

# Install system dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    curl \
    git \
    nmap \
    postgresql-client \
    redis-tools \
    libpcap-dev \
    tshark \
    libsctp-dev \
    wget \
    gnupg \
    software-properties-common \
    && rm -rf /var/lib/apt/lists/*

# Install Metasploit Framework (if available)
RUN if [ "$METASPLOIT_INSTALL" = "true" ]; then \
    curl https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb > msfinstall && \
    chmod +x msfinstall && \
    ./msfinstall && \
    rm msfinstall; \
    fi

# Install NVIDIA drivers if GPU support is enabled
ARG NVIDIA_SUPPORT=false
RUN if [ "$NVIDIA_SUPPORT" = "true" ]; then \
    curl -fsSL https://nvidia.github.io/libnvidia-container/gpgkey | gpg --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg && \
    curl -s -L https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list | \
    tee /etc/apt/sources.list.d/nvidia-container-toolkit.list && \
    apt-get update && apt-get install -y nvidia-container-toolkit nvidia-driver-535; \
    fi

# Install Python dependencies
COPY requirements.txt /app/
WORKDIR /app

RUN pip install --no-cache-dir -r requirements.txt && \
    pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu118

# Install additional security tools
RUN pip install \
    python-nmap \
    pyshark \
    pefile \
    yara-python \
    python-magic \
    boto3 \
    azure-identity \
    azure-mgmt-resource \
    google-cloud-storage \
    google-cloud-compute \
    && rm -rf /root/.cache/pip

# Create application directories
RUN mkdir -p /app/app /app/workers /data/pcaps /data/audio /data/transcripts \
    /data/exports /data/backups /models/whisper /models/pyannote \
    /var/log/overwatch /etc/overwatch

# Copy application code
COPY app/ /app/app/
COPY workers/ /app/workers/
COPY start.sh /app/

# Set permissions
RUN chmod +x /app/start.sh && \
    chown -R nobody:nogroup /app /data /models /var/log/overwatch /etc/overwatch

# Switch to non-root user
USER nobody

# Expose ports
EXPOSE 8000

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Start command
CMD ["/app/start.sh"]
