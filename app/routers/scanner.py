from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from fastapi.responses import JSONResponse
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field
import asyncio
from datetime import datetime
import uuid

from app.sdk.base import ToolWrapper, FindingParser
from app.tools.nmap_wrapper import NmapWrapper
from app.tools.msf_wrapper import MetasploitWrapper
from app.tools.tsf_engine.engine import TSFEngine
from workers.tasks import (
    scan_target, exploit_target, analyze_pcap, 
    batch_scan, process_audio
)

router = APIRouter(prefix="/scanner", tags=["scanner"])

# Pydantic models
class ScanRequest(BaseModel):
    target: str
    scan_type: str = "default"
    ports: str = "1-10000"
    scripts: Optional[List[str]] = None
    output_format: str = "json"

class ExploitRequest(BaseModel):
    target: str
    exploit_module: str
    payload: str = "generic/shell_reverse_tcp"
    options: Dict[str, str] = Field(default_factory=dict)

class PCAPAnalysisRequest(BaseModel):
    pcap_path: str
    extract_audio: bool = True
    analyze_signaling: bool = True

class BatchScanRequest(BaseModel):
    targets: List[str]
    scan_config: Dict[str, Any] = Field(default_factory=dict)

class ScanResponse(BaseModel):
    scan_id: str
    status: str
    target: str
    findings_count: int
    critical_findings: int
    timestamp: datetime

# Initialize tools
nmap_scanner = NmapWrapper()
msf_exploiter = MetasploitWrapper()
tsf_engine = TSFEngine()

@router.post("/nmap/scan", response_model=ScanResponse)
async def execute_nmap_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks
):
    """Execute Nmap scan"""
    try:
        # Generate scan ID
        scan_id = str(uuid.uuid4())
        
        # Execute scan asynchronously
        result = await nmap_scanner.scan(
            target=request.target,
            scan_type=request.scan_type,
            ports=request.ports,
            scripts=request.scripts,
            output_format=request.output_format
        )
        
        if "error" in result:
            raise HTTPException(status_code=500, detail=result["error"])
        
        # Count findings by severity
        findings = result.get("findings", [])
        critical_findings = len([f for f in findings if f.get("severity") == "critical"])
        
        # Store result in background
        background_tasks.add_task(
            store_scan_result,
            scan_id=scan_id,
            target=request.target,
            tool="nmap",
            result=result
        )
        
        return ScanResponse(
            scan_id=scan_id,
            status="completed",
            target=request.target,
            findings_count=len(findings),
            critical_findings=critical_findings,
            timestamp=datetime.utcnow()
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/nmap/scan/async")
async def execute_nmap_scan_async(request: ScanRequest):
    """Execute Nmap scan asynchronously via Celery"""
    try:
        # Submit task to Celery
        task = scan_target.delay(
            target=request.target,
            scan_type=request.scan_type,
            ports=request.ports
        )
        
        return {
            "task_id": task.id,
            "status": "queued",
            "target": request.target,
            "scan_type": request.scan_type,
            "queue": "cpu_tasks"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/metasploit/exploit")
async def execute_metasploit_exploit(request: ExploitRequest):
    """Execute Metasploit exploit"""
    try:
        result = await msf_exploiter.exploit(
            target=request.target,
            exploit_module=request.exploit_module,
            payload=request.payload,
            options=request.options
        )
        
        return result
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/metasploit/exploit/async")
async def execute_metasploit_exploit_async(request: ExploitRequest):
    """Execute Metasploit exploit asynchronously via Celery"""
    try:
        task = exploit_target.delay(
            target=request.target,
            exploit_module=request.exploit_module,
            payload=request.payload
        )
        
        return {
            "task_id": task.id,
            "status": "queued",
            "target": request.target,
            "exploit": request.exploit_module,
            "queue": "cpu_tasks"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/tsf/analyze")
async def execute_tsf_analysis(request: PCAPAnalysisRequest):
    """Execute TSF PCAP analysis"""
    try:
        result = await tsf_engine.analyze_pcap(
            pcap_path=request.pcap_path,
            extract_audio=request.extract_audio,
            analyze_signaling=request.analyze_signaling
        )
        
        return result
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/tsf/analyze/async")
async def execute_tsf_analysis_async(request: PCAPAnalysisRequest):
    """Execute TSF PCAP analysis asynchronously via Celery"""
    try:
        task = analyze_pcap.delay(
            pcap_path=request.pcap_path,
            extract_audio=request.extract_audio
        )
        
        return {
            "task_id": task.id,
            "status": "queued",
            "pcap_file": request.pcap_path,
            "queue": "cpu_tasks"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/batch/scan")
async def execute_batch_scan(request: BatchScanRequest):
    """Execute batch scan on multiple targets"""
    try:
        task = batch_scan.delay(
            targets=request.targets,
            scan_config=request.scan_config
        )
        
        return {
            "task_id": task.id,
            "status": "queued",
            "targets_count": len(request.targets),
            "scan_config": request.scan_config,
            "queue": "cpu_tasks"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/audio/process/async")
async def process_audio_async(
    audio_file: str,
    analysis_types: List[str] = None
):
    """Process audio file asynchronously via Celery"""
    try:
        if analysis_types is None:
            analysis_types = ["speech_to_text", "speaker_diarization"]
        
        task = process_audio.delay(
            audio_file=audio_file,
            analysis_types=analysis_types
        )
        
        return {
            "task_id": task.id,
            "status": "queued",
            "audio_file": audio_file,
            "analysis_types": analysis_types,
            "queue": "gpu_tasks"
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/tools")
async def get_available_tools():
    """Get list of available security tools"""
    tools = [
        {
            "name": "nmap",
            "description": "Network discovery and security auditing",
            "categories": ["recon", "vulnerability"],
            "async_support": True,
            "gpu_required": False
        },
        {
            "name": "metasploit",
            "description": "Penetration testing framework",
            "categories": ["exploitation", "post-exploitation"],
            "async_support": True,
            "gpu_required": False
        },
        {
            "name": "tsf_engine",
            "description": "Telecom Security & Forensic engine",
            "categories": ["telecom", "forensic", "signaling"],
            "async_support": True,
            "gpu_required": False
        },
        {
            "name": "audio_intelligence",
            "description": "Audio processing and transcription",
            "categories": ["ai", "audio", "transcription"],
            "async_support": True,
            "gpu_required": True
        }
    ]
    
    return {"tools": tools}

@router.get("/status/{task_id}")
async def get_task_status(task_id: str):
    """Get status of a Celery task"""
    from celery.result import AsyncResult
    from workers.celery_app import app
    
    task_result = AsyncResult(task_id, app=app)
    
    response = {
        "task_id": task_id,
        "status": task_result.status,
        "result": task_result.result if task_result.ready() else None,
        "date_done": task_result.date_done.isoformat() if task_result.date_done else None
    }
    
    return response

@router.get("/results/recent")
async def get_recent_results(limit: int = 50, tool: Optional[str] = None):
    """Get recent scan results"""
    try:
        from sqlalchemy import create_engine, text
        
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            return {"error": "Database not configured"}
        
        engine = create_engine(db_url)
        
        query = """
            SELECT id, target, tool, findings_count, critical_findings, 
                   high_findings, status, created_at
            FROM scan_results
            WHERE 1=1
        """
        
        params = {}
        
        if tool:
            query += " AND tool = :tool"
            params["tool"] = tool
        
        query += " ORDER BY created_at DESC LIMIT :limit"
        params["limit"] = limit
        
        with engine.connect() as conn:
            results = conn.execute(text(query), params)
            rows = results.fetchall()
        
        return {
            "results": [
                {
                    "id": str(row[0]),
                    "target": row[1],
                    "tool": row[2],
                    "findings_count": row[3],
                    "critical_findings": row[4],
                    "high_findings": row[5],
                    "status": row[6],
                    "created_at": row[7].isoformat() if row[7] else None
                }
                for row in rows
            ],
            "count": len(rows),
            "tool_filter": tool
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/findings")
async def get_findings(
    severity: Optional[str] = None,
    status: Optional[str] = "open",
    limit: int = 100,
    offset: int = 0
):
    """Get findings with filters"""
    try:
        from sqlalchemy import create_engine, text
        
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            return {"error": "Database not configured"}
        
        engine = create_engine(db_url)
        
        query = """
            SELECT f.id, f.title, f.severity, f.category, f.target, f.port,
                   f.protocol, f.cvss_score, f.status, f.created_at,
                   s.tool as scan_tool
            FROM findings f
            LEFT JOIN scan_results s ON f.scan_id = s.id
            WHERE f.status = :status
        """
        
        params = {"status": status, "limit": limit, "offset": offset}
        
        if severity:
            query += " AND f.severity = :severity"
            params["severity"] = severity
        
        query += " ORDER BY f.created_at DESC LIMIT :limit OFFSET :offset"
        
        with engine.connect() as conn:
            results = conn.execute(text(query), params)
            rows = results.fetchall()
        
        # Get total count
        count_query = "SELECT COUNT(*) FROM findings WHERE status = :status"
        count_params = {"status": status}
        
        if severity:
            count_query += " AND severity = :severity"
            count_params["severity"] = severity
        
        with engine.connect() as conn:
            count_result = conn.execute(text(count_query), count_params)
            total_count = count_result.scalar()
        
        return {
            "findings": [
                {
                    "id": str(row[0]),
                    "title": row[1],
                    "severity": row[2],
                    "category": row[3],
                    "target": row[4],
                    "port": row[5],
                    "protocol": row[6],
                    "cvss_score": float(row[7]) if row[7] else None,
                    "status": row[8],
                    "created_at": row[9].isoformat() if row[9] else None,
                    "scan_tool": row[10]
                }
                for row in rows
            ],
            "total_count": total_count,
            "limit": limit,
            "offset": offset,
            "filters": {
                "severity": severity,
                "status": status
            }
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

async def store_scan_result(scan_id: str, target: str, tool: str, result: Dict[str, Any]):
    """Store scan result in database"""
    try:
        from sqlalchemy import create_engine, text
        
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            return
        
        engine = create_engine(db_url)
        
        findings = result.get("findings", [])
        critical_findings = len([f for f in findings if f.get("severity") == "critical"])
        high_findings = len([f for f in findings if f.get("severity") == "high"])
        
        query = text("""
            INSERT INTO scan_results 
            (id, target, tool, result, findings_count, critical_findings, high_findings)
            VALUES (:id, :target, :tool, :result, :findings_count, :critical_findings, :high_findings)
        """)
        
        with engine.connect() as conn:
            conn.execute(query, {
                "id": scan_id,
                "target": target,
                "tool": tool,
                "result": json.dumps(result),
                "findings_count": len(findings),
                "critical_findings": critical_findings,
                "high_findings": high_findings
            })
            conn.commit()
        
        # Also store individual findings
        for finding in findings:
            store_finding(scan_id, finding)
        
    except Exception as e:
        logging.error(f"Failed to store scan result: {e}")

def store_finding(scan_id: str, finding: Dict[str, Any]):
    """Store individual finding in database"""
    try:
        from sqlalchemy import create_engine, text
        
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            return
        
        engine = create_engine(db_url)
        
        query = text("""
            INSERT INTO findings 
            (scan_id, finding_id, title, description, severity, category, target, port, protocol, 
             cve, cvss_score, evidence, remediation, references, raw_data)
            VALUES (:scan_id, :finding_id, :title, :description, :severity, :category, :target, :port, :protocol,
                    :cve, :cvss_score, :evidence, :remediation, :references, :raw_data)
        """)
        
        with engine.connect() as conn:
            conn.execute(query, {
                "scan_id": scan_id,
                "finding_id": finding.get("id", str(uuid.uuid4())),
                "title": finding.get("title", ""),
                "description": finding.get("description", ""),
                "severity": finding.get("severity", "info"),
                "category": finding.get("category", ""),
                "target": finding.get("target", ""),
                "port": finding.get("port"),
                "protocol": finding.get("protocol", ""),
                "cve": finding.get("cve", []),
                "cvss_score": finding.get("cvss"),
                "evidence": json.dumps(finding.get("evidence", {})),
                "remediation": finding.get("remediation", ""),
                "references": finding.get("references", []),
                "raw_data": json.dumps(finding.get("raw_data", {}))
            })
            conn.commit()
        
    except Exception as e:
        logging.error(f"Failed to store finding: {e}")
