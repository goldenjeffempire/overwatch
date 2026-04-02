#!/bin/bash

set -e

echo "[+] Initializing OVERWATCH Platform..."

# -----------------------------
# CHECK DEPENDENCIES
# -----------------------------
if ! command -v docker &> /dev/null; then
    echo "[!] Docker not found. Please install Docker first."
    exit 1
fi

if ! docker compose version &> /dev/null; then
    echo "[!] Docker Compose not found."
    exit 1
fi

# -----------------------------
# GENERATE ENV FILE
# -----------------------------
if [ ! -f .env ]; then
    echo "[+] Generating .env with secure keys..."

    ENCRYPTION_KEY=$(openssl rand -base64 32)
    MEDIA_ENCRYPTION_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
    DB_PASSWORD=$(openssl rand -base64 16 | tr -d '/+=' | cut -c1-20)
    REDIS_PASSWORD=$(openssl rand -base64 16 | tr -d '/+=' | cut -c1-20)

    cat > .env <<EOF
# Database
DB_PASSWORD=${DB_PASSWORD}
DATABASE_URL=postgresql://overwatch:${DB_PASSWORD}@postgres/overwatch

# Redis
REDIS_PASSWORD=${REDIS_PASSWORD}
REDIS_URL=redis://:${REDIS_PASSWORD}@redis:6379/0

# Encryption Keys
ENCRYPTION_KEY=${ENCRYPTION_KEY}
MEDIA_ENCRYPTION_KEY=${MEDIA_ENCRYPTION_KEY}

# Elasticsearch
ELASTICSEARCH_URL=http://elasticsearch:9200

# API Keys
OPENAI_API_KEY=your_key_here
HUGGINGFACE_TOKEN=your_token_here

# Security Tools
METASPLOIT_PATH=/usr/share/metasploit-framework
NMAP_PATH=/usr/bin/nmap

# TSF Engine
SCTP_TEST_MODE=true
MAX_PCAP_SIZE_MB=1024

# GPU
CUDA_VISIBLE_DEVICES=0

# Logging
LOG_LEVEL=INFO

# Scope
ENFORCE_SCOPE=true
EOF

    echo "[+] .env created"
else
    echo "[+] Using existing .env file"
fi

# -----------------------------
# CREATE SCOPE FILE
# -----------------------------
if [ ! -f scope.txt ]; then
    echo "[+] Creating scope.txt..."
    cat > scope.txt <<EOF
# OVERWATCH Scope File
# Add authorized targets (one per line)
# Examples:
# 192.168.1.0/24
# 10.0.0.*
# example.com
EOF
    echo "[+] scope.txt created"
fi

# -----------------------------
# BUILD & START
# -----------------------------
echo "[+] Building Docker images..."
docker compose build

echo "[+] Starting services..."
docker compose up -d

# -----------------------------
# WAIT & STATUS
# -----------------------------
echo "[+] Waiting for startup..."
sleep 20

docker compose ps

# -----------------------------
# HEALTH CHECK
# -----------------------------
echo "[+] Checking API..."
for i in {1..10}; do
    if curl -s http://localhost:8000/health > /dev/null; then
        echo "[+] API is ready ✅"
        break
    else
        echo "[...] Waiting ($i/10)"
        sleep 3
    fi
done

echo ""
echo "[+] OVERWATCH READY 🚀"
echo "API: http://localhost:8000"
echo "Docs: http://localhost:8000/docs"
echo ""
echo "Stop with: docker compose down"
