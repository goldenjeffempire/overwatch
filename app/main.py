from fastapi import FastAPI, Depends, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from contextlib import asynccontextmanager
import logging
from typing import List, Dict, Any
import os
from datetime import datetime
import uuid

from app.routers import audio_intel, scanner
from app.sdk.base import ToolWrapper
from app.tools.nmap_wrapper import NmapWrapper
from app.tools.msf_wrapper import MetasploitWrapper
from app.tools.tsf_engine.engine import TSFEngine

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/var/log/overwatch/api.log'),
        logging.StreamHandler()
    ]
)

logger = logging.getLogger("overwatch")

# Security
security = HTTPBearer()

# Global tool instances
nmap_scanner = None
msf_exploiter = None
tsf_engine = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan manager for startup/shutdown"""
    # Startup
    global nmap_scanner, msf_exploiter, tsf_engine
    
    logger.info("Initializing OVERWATCH platform...")
    
    # Initialize tools
    nmap_scanner = NmapWrapper()
    msf_exploiter = MetasploitWrapper()
    tsf_engine = TSFEngine()
    
    logger.info("Tools initialized successfully")
    
    yield
    
    # Shutdown
    logger.info("Shutting down OVERWATCH platform...")
    if tsf_engine:
        tsf_engine.carver.cleanup()

# Create FastAPI app
app = FastAPI(
    title="OVERWATCH Intelligence Platform",
    description="Modular security intelligence and telecom forensic platform",
    version="1.0.0",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure properly in production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(audio_intel.router)
app.include_router(scanner.router)

# Authentication middleware
async def verify_token(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Verify API token"""
    token = credentials.credentials
    valid_tokens = os.getenv("API_TOKENS", "").split(",")
    
    if token not in valid_tokens:
        raise HTTPException(
            status_code=401,
            detail="Invalid API token"
        )
    
    return token

# Health endpoint
@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "services": {
            "api": "running",
            "database": "checking",
            "elasticsearch": "checking",
            "redis": "checking"
        }
    }

# Status endpoint
@app.get("/status")
async def system_status(token: str = Depends(verify_token)):
    """System status with tool availability"""
    tools_status = {}
    
    if nmap_scanner:
        # Check nmap availability
        try:
            result = nmap_scanner.execute_shell(["nmap", "--version"])
            tools_status["nmap"] = "available" if result["returncode"] == 0 else "unavailable"
        except:
            tools_status["nmap"] = "unavailable"
    
    if msf_exploiter:
        # Check metasploit availability
        try:
            import subprocess
            result = subprocess.run(["msfconsole", "--version"], capture_output=True)
            tools_status["metasploit"] = "available" if result.returncode == 0 else "unavailable"
        except:
            tools_status["metasploit"] = "unavailable"
    
    if tsf_engine:
        # Check TSF dependencies
        deps = ["tshark", "sox", "sctp_test"]
        for dep in deps:
            try:
                result = subprocess.run(["which", dep], capture_output=True)
                tools_status[dep] = "available" if result.returncode == 0 else "unavailable"
            except:
                tools_status[dep] = "unavailable"
    
    return {
        "status": "operational",
        "timestamp": datetime.utcnow().isoformat(),
        "tools": tools_status,
        "version": "1.0.0"
    }

# Tool execution endpoints
@app.post("/tools/nmap/scan")
async def nmap_scan(
    target: str,
    scan_type: str = "default",
    ports: str = "1-10000",
    token: str = Depends(verify_token),
    background_tasks: BackgroundTasks = None
):
    """Execute Nmap scan"""
    if not nmap_scanner:
        raise HTTPException(status_code=503, detail="Nmap scanner not available")
    
    # Run scan
    result = await nmap_scanner.scan(
        target=target,
        scan_type=scan_type,
        ports=ports,
        output_format="json"
    )
    
    # Log to Elasticsearch if available
    if background_tasks:
        background_tasks.add_task(
            log_scan_result,
            tool="nmap",
            target=target,
            result=result
        )
    
    return result

@app.post("/tools/metasploit/exploit")
async def metasploit_exploit(
    target: str,
    exploit_module: str,
    payload: str = "generic/shell_reverse_tcp",
    options: Dict[str, str] = None,
    token: str = Depends(verify_token)
):
    """Execute Metasploit exploit"""
    if not msf_exploiter:
        raise HTTPException(status_code=503, detail="Metasploit not available")
    
    result = await msf_exploiter.exploit(
        target=target,
        exploit_module=exploit_module,
        payload=payload,
        options=options or {}
    )
    
    return result

@app.post("/tools/tsf/analyze")
async def tsf_analyze(
    pcap_path: str,
    extract_audio: bool = True,
    analyze_signaling: bool = True,
    token: str = Depends(verify_token)
):
    """Analyze telecom PCAP with TSF engine"""
    if not tsf_engine:
        raise HTTPException(status_code=503, detail="TSF engine not available")
    
    result = await tsf_engine.analyze_pcap(
        pcap_path=pcap_path,
        extract_audio=extract_audio,
        analyze_signaling=analyze_signaling
    )
    
    return result

@app.post("/tools/tsf/test-ss7")
async def test_ss7_security(
    target_ip: str,
    test_type: str = "sri",
    token: str = Depends(verify_token)
):
    """Test SS7 network security"""
    if not tsf_engine:
        raise HTTPException(status_code=503, detail="TSF engine not available")
    
    result = await tsf_engine.test_ss7_security(
        target_ip=target_ip,
        test_type=test_type
    )
    
    return result

# Batch operations
@app.post("/batch/scan")
async def batch_scan(
    targets: List[str],
    scan_config: Dict[str, Any],
    token: str = Depends(verify_token),
    background_tasks: BackgroundTasks = None
):
    """Execute batch scans on multiple targets"""
    results = []
    
    for target in targets:
        if nmap_scanner:
            result = await nmap_scanner.scan(
                target=target,
                scan_type=scan_config.get("scan_type", "default"),
                ports=scan_config.get("ports", "1-10000"),
                output_format="json"
            )
            results.append(result)
            
            if background_tasks:
                background_tasks.add_task(
                    log_scan_result,
                    tool="nmap_batch",
                    target=target,
                    result=result
                )
    
    return {
        "total_targets": len(targets),
        "completed_scans": len(results),
        "results": results
    }

# Helper functions
async def log_scan_result(tool: str, target: str, result: Dict[str, Any]):
    """Log scan results to Elasticsearch"""
    try:
        from elasticsearch import Elasticsearch
        
        es = Elasticsearch(
            [os.getenv("ELASTICSEARCH_URL", "http://elasticsearch:9200")],
            verify_certs=False
        )
        
        doc = {
            "tool": tool,
            "target": target,
            "timestamp": datetime.utcnow().isoformat(),
            "result": result,
            "scan_id": str(uuid.uuid4())
        }
        
        es.index(
            index="scan-results",
            document=doc,
            id=doc["scan_id"]
        )
        
        logger.info(f"Logged scan result for {target} using {tool}")
        
    except Exception as e:
        logger.error(f"Failed to log scan result: {e}")

# Error handlers
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    """Global exception handler"""
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    
    return {
        "error": "Internal server error",
        "detail": str(exc),
        "timestamp": datetime.utcnow().isoformat()
    }

if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
        log_level="info"
    )
