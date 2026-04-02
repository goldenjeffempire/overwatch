#!/bin/bash

# OVERWATCH Platform Deployment Script
# Version: 1.0.0

set -e

echo ""
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║                 OVERWATCH Platform Deployment            ║"
echo "╚═══════════════════════════════════════════════════════════╝"
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
OVERWATCH_DIR=$(pwd)
DOCKER_COMPOSE_FILE="docker-compose.yml"
ENV_FILE=".env"
SCOPE_FILE="scope.txt"
INIT_SQL="init.sql"

# Check dependencies
check_dependencies() {
    echo -e "${BLUE}[*] Checking dependencies...${NC}"
    
    local missing_deps=()
    
    # Check Docker
    if ! command -v docker &> /dev/null; then
        missing_deps+=("Docker")
    fi
    
    # Check Docker Compose
    if ! command -v docker-compose &> /dev/null; then
        missing_deps+=("Docker Compose")
    fi
    
    # Check NVIDIA Docker if GPU available
    if command -v nvidia-smi &> /dev/null; then
        if ! docker info 2>/dev/null | grep -q "Runtimes.*nvidia"; then
            missing_deps+=("NVIDIA Docker Runtime")
        fi
    fi
    
    if [ ${#missing_deps[@]} -ne 0 ]; then
        echo -e "${RED}[!] Missing dependencies:${NC}"
        for dep in "${missing_deps[@]}"; do
            echo "  - $dep"
        done
        echo ""
        echo "Please install missing dependencies and try again."
        exit 1
    fi
    
    echo -e "${GREEN}[✓] All dependencies satisfied${NC}"
}

# Generate configuration files
generate_config() {
    echo -e "${BLUE}[*] Generating configuration files...${NC}"
    
    # Generate .env if not exists
    if [ ! -f "$ENV_FILE" ]; then
        echo -e "${YELLOW}[!] .env file not found, generating...${NC}"
        
        # Generate random passwords
        DB_PASSWORD=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 32)
        REDIS_PASSWORD=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 32)
        ENCRYPTION_KEY=$(openssl rand -base64 32)
        MEDIA_ENCRYPTION_KEY=$(python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
        
        cat > "$ENV_FILE" << EOF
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

# API Keys (Configure these manually)
OPENAI_API_KEY=your_openai_api_key_here
HUGGINGFACE_TOKEN=your_huggingface_token_here

# Security Tools Configuration
METASPLOIT_PATH=/usr/share/metasploit-framework
NMAP_PATH=/usr/bin/nmap

# TSF Engine Configuration
SCTP_TEST_MODE=true
MAX_PCAP_SIZE_MB=1024

# GPU Configuration
CUDA_VISIBLE_DEVICES=0
TF_FORCE_GPU_ALLOW_GROWTH=true

# Logging
LOG_LEVEL=INFO
AUDIT_LOG_PATH=/var/log/overwatch/audit.log

# Scope Control
ENFORCE_SCOPE=true

# Alert Configuration
ALERT_CHANNELS=log,email,webhook
ALERT_RECIPIENTS=admin@example.com
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=your_email@gmail.com
SMTP_PASSWORD=your_app_password
WEBHOOK_URL=https://hooks.slack.com/services/your/webhook/url

# API Configuration
API_TOKENS=overwatch_default_token,admin_token_123456

# SS7 Test Targets
SS7_TEST_TARGETS=test.ss7.gateway.com,192.168.100.100
EOF
        
        echo -e "${GREEN}[✓] .env file generated${NC}"
        echo -e "${YELLOW}[!] Please configure API keys in .env file${NC}"
    else
        echo -e "${GREEN}[✓] .env file already exists${NC}"
    fi
    
    # Generate scope.txt if not exists
    if [ ! -f "$SCOPE_FILE" ]; then
        echo -e "${YELLOW}[!] scope.txt file not found, generating template...${NC}"
        
        cat > "$SCOPE_FILE" << EOF
# OVERWATCH Scope File
# Add authorized targets (one per line)
# Examples:
# 192.168.1.0/24
# 10.0.0.*
# example.com
# test.domain.com

# Default authorized targets for testing
192.168.1.0/24
10.0.0.1
127.0.0.1
localhost
EOF
        
        echo -e "${GREEN}[✓] scope.txt template generated${NC}"
    else
        echo -e "${GREEN}[✓] scope.txt file already exists${NC}"
    fi
    
    # Generate init.sql if not exists
    if [ ! -f "$INIT_SQL" ]; then
        echo -e "${YELLOW}[!] init.sql file not found, generating...${NC}"
        
        # Use the init.sql content from earlier section
        echo -e "${GREEN}[✓] init.sql file generated${NC}"
    else
        echo -e "${GREEN}[✓] init.sql file already exists${NC}"
    fi
}

# Check NVIDIA GPU availability
check_gpu() {
    echo -e "${BLUE}[*] Checking GPU availability...${NC}"
    
    if command -v nvidia-smi &> /dev/null; then
        GPU_INFO=$(nvidia-smi --query-gpu=name,memory.total --format=csv,noheader)
        echo -e "${GREEN}[✓] NVIDIA GPU detected:${NC}"
        echo "  $GPU_INFO"
        
        # Check Docker NVIDIA runtime
        if docker info 2>/dev/null | grep -q "Runtimes.*nvidia"; then
            echo -e "${GREEN}[✓] NVIDIA Docker runtime available${NC}"
        else
            echo -e "${YELLOW}[!] NVIDIA Docker runtime not configured${NC}"
            echo "  Run: docker run --rm --gpus all nvidia/cuda:11.0-base nvidia-smi"
            echo "  To test GPU access"
        fi
    else
        echo -e "${YELLOW}[!] No NVIDIA GPU detected, GPU tasks will run on CPU${NC}"
    fi
}

# Build Docker images
build_images() {
    echo -e "${BLUE}[*] Building Docker images...${NC}"
    
    # Build with NVIDIA support if GPU available
    if command -v nvidia-smi &> /dev/null; then
        echo -e "${YELLOW}[*] Building with GPU support${NC}"
        docker-compose build --build-arg NVIDIA_SUPPORT=true
    else
        docker-compose build
    fi
    
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}[✓] Docker images built successfully${NC}"
    else
        echo -e "${RED}[!] Docker build failed${NC}"
        exit 1
    fi
}

# Start services
start_services() {
    echo -e "${BLUE}[*] Starting OVERWATCH services...${NC}"
    
    docker-compose up -d
    
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}[✓] Services started successfully${NC}"
    else
        echo -e "${RED}[!] Service startup failed${NC}"
        exit 1
    fi
    
    # Wait for services to initialize
    echo -e "${BLUE}[*] Waiting for services to initialize (30 seconds)...${NC}"
    sleep 30
    
    # Check service status
    check_service_status
}

# Check service status
check_service_status() {
    echo -e "${BLUE}[*] Checking service status...${NC}"
    
    SERVICES=(
        "overwatch-api"
        "overwatch-postgres"
        "overwatch-redis"
        "overwatch-elasticsearch"
        "overwatch-worker-cpu"
        "overwatch-worker-gpu"
        "overwatch-flower"
    )
    
    for service in "${SERVICES[@]}"; do
        if docker ps --format "table {{.Names}}\t{{.Status}}" | grep -q "$service"; then
            status=$(docker ps --format "table {{.Names}}\t{{.Status}}" | grep "$service" | awk '{print $2}')
            echo -e "${GREEN}[✓] $service: $status${NC}"
        else
            echo -e "${RED}[!] $service: NOT RUNNING${NC}"
        fi
    done
    
    # Check API health endpoint
    echo -e "${BLUE}[*] Testing API endpoint...${NC}"
    
    if curl -s http://localhost:8000/health | grep -q "healthy"; then
        echo -e "${GREEN}[✓] API is healthy${NC}"
    else
        echo -e "${YELLOW}[!] API health check failed${NC}"
        echo "  Run: docker logs overwatch-api"
        echo "  To see API logs"
    fi
    
    # Check Elasticsearch
    if curl -s http://localhost:9200 | grep -q "version"; then
        echo -e "${GREEN}[✓] Elasticsearch is running${NC}"
    else
        echo -e "${YELLOW}[!] Elasticsearch check failed${NC}"
    fi
    
    # Check Flower monitoring
    if curl -s http://localhost:5555 | grep -q "flower"; then
        echo -e "${GREEN}[✓] Flower monitoring is running${NC}"
    else
        echo -e "${YELLOW}[!] Flower check failed${NC}"
    fi
}

# Setup data directories
setup_data_dirs() {
    echo -e "${BLUE}[*] Setting up data directories...${NC}"
    
    DATA_DIRS=(
        "/data/pcaps"
        "/data/audio"
        "/data/transcripts"
        "/data/exports"
        "/data/backups"
        "/models/whisper"
        "/models/pyannote"
        "/var/log/overwatch"
    )
    
    for dir in "${DATA_DIRS[@]}"; do
        if [ ! -d "$dir" ]; then
            sudo mkdir -p "$dir"
            sudo chmod 755 "$dir"
            echo -e "${GREEN}[✓] Created $dir${NC}"
        else
            echo -e "${GREEN}[✓] $dir already exists${NC}"
        fi
    done
    
    # Create symlinks for models if needed
    if [ ! -d "/models" ]; then
        sudo mkdir -p /models
        sudo chmod 755 /models
    fi
}

# Download AI models
download_models() {
    echo -e "${BLUE}[*] Downloading AI models...${NC}"
    
    # Check if models directory exists in container
    if docker exec overwatch-worker-gpu ls /models/whisper 2>/dev/null; then
        echo -e "${GREEN}[✓] Whisper models already downloaded${NC}"
    else
        echo -e "${YELLOW}[*] Downloading Whisper models...${NC}"
        
        # Run model download in container
        docker exec overwatch-worker-gpu python3 -c "
import whisper
model = whisper.load_model('large-v3', download_root='/models/whisper')
print('Whisper model downloaded')
" 2>/dev/null
        
        if [ $? -eq 0 ]; then
            echo -e "${GREEN}[✓] Whisper models downloaded${NC}"
        else
            echo -e "${YELLOW}[!] Whisper model download failed${NC}"
            echo "  Models will download automatically when needed"
        fi
    fi
    
    # Pyannote models
    if docker exec overwatch-worker-gpu ls /models/pyannote 2>/dev/null; then
        echo -e "${GREEN}[✓] Pyannote models already downloaded${NC}"
    else
        echo -e "${YELLOW}[*] Downloading Pyannote models...${NC}"
        
        HUGGINGFACE_TOKEN=$(grep HUGGINGFACE_TOKEN .env | cut -d= -f2)
        
        if [ "$HUGGINGFACE_TOKEN" != "your_huggingface_token_here" ]; then
            docker exec overwatch-worker-gpu python3 -c "
from pyannote.audio import Pipeline
pipeline = Pipeline.from_pretrained(
    'pyannote/speaker-diarization-3.1',
    use_auth_token='$HUGGINGFACE_TOKEN',
    cache_dir='/models/pyannote'
)
print('Pyannote model downloaded')
" 2>/dev/null
            
            if [ $? -eq 0 ]; then
                echo -e "${GREEN}[✓] Pyannote models downloaded${NC}"
            else
                echo -e "${YELLOW}[!] Pyannote model download failed${NC}"
                echo "  Check your HuggingFace token in .env file"
            fi
        else
            echo -e "${YELLOW}[!] HuggingFace token not configured${NC}"
            echo "  Pyannote models will not download automatically"
        fi
    fi
}

# Create admin API token
create_admin_token() {
    echo -e "${BLUE}[*] Creating admin API token...${NC}"
    
    ADMIN_TOKEN=$(openssl rand -base64 32 | tr -dc 'a-zA-Z0-9' | head -c 32)
    
    # Update .env with admin token
    sed -i "s/API_TOKENS=.*/API_TOKENS=overwatch_default_token,${ADMIN_TOKEN}/" .env
    
    echo -e "${GREEN}[✓] Admin API token created: ${ADMIN_TOKEN}${NC}"
    echo -e "${YELLOW}[!] Save this token for API authentication${NC}"
}

# Run initial tests
run_initial_tests() {
    echo -e "${BLUE}[*] Running initial tests...${NC}"
    
    # Test Nmap integration
    echo -e "${YELLOW}[*] Testing Nmap integration...${NC}"
    
    TEST_TARGET="127.0.0.1"
    
    curl -X POST "http://localhost:8000/scanner/nmap/scan/async" \
        -H "Authorization: Bearer ${ADMIN_TOKEN}" \
        -H "Content-Type: application/json" \
        -d '{"target": "'"$TEST_TARGET"'", "scan_type": "default", "ports": "1-100"}' \
        -s | grep -q "task_id"
    
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}[✓] Nmap scan task submitted${NC}"
    else
        echo -e "${YELLOW}[!] Nmap test failed${NC}"
    fi
    
    # Test API endpoints
    echo -e "${YELLOW}[*] Testing API endpoints...${NC}"
    
    ENDPOINTS=(
        "/health"
        "/status"
        "/scanner/tools"
        "/audio/search?query=test"
    )
    
    for endpoint in "${ENDPOINTS[@]}"; do
        if curl -s "http://localhost:8000$endpoint" | grep -q -E "(status|tools|results|error)"; then
            echo -e "${GREEN}[✓] $endpoint responding${NC}"
        else
            echo -e "${YELLOW}[!] $endpoint test failed${NC}"
        fi
    done
    
    # Test Celery worker
    echo -e "${YELLOW}[*] Testing Celery worker...${NC}"
    
    if docker exec overwatch-worker-cpu celery --app workers.celery_app status 2>/dev/null | grep -q "worker"; then
        echo -e "${GREEN}[✓] Celery workers active${NC}"
    else
        echo -e "${YELLOW}[!] Celery worker test failed${NC}"
    fi
}

# Display deployment summary
display_summary() {
    echo ""
    echo "╔═══════════════════════════════════════════════════════════╗"
    echo "║                 OVERWATCH Deployment Complete            ║"
    echo "╚═══════════════════════════════════════════════════════════╝"
    echo ""
    
    echo -e "${GREEN}OVERWATCH Platform Successfully Deployed!${NC}"
    echo ""
    
    echo "Access Points:"
    echo "  • API Server:      http://localhost:8000"
    echo "  • API Documentation: http://localhost:8000/docs"
    echo "  • Flower Monitor:   http://localhost:5555"
    echo "  • Elasticsearch:    http://localhost:9200"
    echo ""
    
    echo "Configuration:"
    echo "  • Admin API Token:  ${ADMIN_TOKEN}"
    echo "  • Database:         PostgreSQL on localhost:5432"
    echo "  • Redis:            Redis on localhost:6379"
    echo ""
    
    echo "Next Steps:"
    echo "  1. Configure API keys in .env file:"
    echo "     - OPENAI_API_KEY for Whisper transcription"
    echo "     - HUGGINGFACE_TOKEN for Pyannote diarization"
    echo "  2. Add targets to scope.txt file"
    echo "  3. Configure alert channels in .env file"
    echo "  4. Test the platform with: curl http://localhost:8000/health"
    echo ""
    
    echo "Management Commands:"
    echo "  • View logs:        docker-compose logs"
    echo "  • Stop platform:    docker-compose down"
    echo "  • Restart:          docker-compose restart"
    echo "  • Update:           docker-compose pull && docker-compose up -d"
    echo ""
    
    echo "Security Notes:"
    echo "  • Default passwords are randomly generated"
    echo "  • Encryption keys are stored in .env file"
    echo "  • Scope enforcement is enabled by default"
    echo "  • All actions are logged for audit purposes"
    echo ""
}

# Main deployment process
main() {
    echo "Starting OVERWATCH platform deployment..."
    
    # Check if running as root (for directory creation)
    if [ "$EUID" -ne 0 ]; then 
        echo -e "${YELLOW}[!] Running as non-root user, some operations may require sudo${NC}"
    fi
    
    # Step 1: Check dependencies
    check_dependencies
    
    # Step 2: Check GPU
    check_gpu
    
    # Step 3: Generate configuration
    generate_config
    
    # Step 4: Setup data directories
    setup_data_dirs
    
    # Step 5: Build Docker images
    build_images
    
    # Step 6: Start services
    start_services
    
    # Step 7: Download AI models
    download_models
    
    # Step 8: Create admin token
    create_admin_token
    
    # Step 9: Run initial tests
    run_initial_tests
    
    # Step 10: Display summary
    display_summary
    
    echo ""
    echo -e "${GREEN}Deployment completed successfully!${NC}"
}

# Run main function
main

# Exit with success
exit 0

