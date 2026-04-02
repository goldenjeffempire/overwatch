from celery import shared_task, group, chain
from celery.utils.log import get_task_logger
import asyncio
import json
from typing import List, Dict, Any
from datetime import datetime, timedelta
import os
from pathlib import Path
import shutil
import subprocess

logger = get_task_logger(__name__)

# Import tool wrappers
from app.tools.nmap_wrapper import NmapWrapper
from app.tools.msf_wrapper import MetasploitWrapper
from app.tools.tsf_engine.engine import TSFEngine
from app.routers.audio_intel import AudioIntelligencePipeline

# Initialize tools
nmap_scanner = NmapWrapper()
msf_exploiter = MetasploitWrapper()
tsf_engine = TSFEngine()
audio_pipeline = AudioIntelligencePipeline()

@shared_task(name="workers.tasks.scan_target", queue="cpu_tasks")
def scan_target(target: str, scan_type: str = "default", ports: str = "1-10000"):
    """Celery task for scanning a target"""
    try:
        # Run async function in sync context
        async def run_scan():
            return await nmap_scanner.scan(
                target=target,
                scan_type=scan_type,
                ports=ports,
                output_format="json"
            )
        
        # Execute async function
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(run_scan())
        loop.close()
        
        # Store result
        store_scan_result.delay(target, result)
        
        return {
            "status": "completed",
            "target": target,
            "scan_type": scan_type,
            "findings_count": len(result.get("findings", [])),
            "task_id": scan_target.request.id
        }
        
    except Exception as e:
        logger.error(f"Scan task failed for {target}: {e}")
        return {
            "status": "failed",
            "target": target,
            "error": str(e),
            "task_id": scan_target.request.id
        }

@shared_task(name="workers.tasks.exploit_target", queue="cpu_tasks")
def exploit_target(target: str, exploit_module: str, payload: str = None):
    """Celery task for exploiting a target"""
    try:
        async def run_exploit():
            return await msf_exploiter.exploit(
                target=target,
                exploit_module=exploit_module,
                payload=payload or "generic/shell_reverse_tcp",
                options={"RHOSTS": target}
            )
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(run_exploit())
        loop.close()
        
        # Log exploit attempt
        logger.info(f"Exploit attempt: {exploit_module} on {target}")
        
        return {
            "status": "completed",
            "target": target,
            "exploit": exploit_module,
            "session_established": result.get("session_established", False),
            "task_id": exploit_target.request.id
        }
        
    except Exception as e:
        logger.error(f"Exploit task failed for {target}: {e}")
        return {
            "status": "failed",
            "target": target,
            "error": str(e),
            "task_id": exploit_target.request.id
        }

@shared_task(name="workers.tasks.analyze_pcap", queue="cpu_tasks")
def analyze_pcap(pcap_path: str, extract_audio: bool = True):
    """Celery task for PCAP analysis"""
    try:
        async def run_analysis():
            return await tsf_engine.analyze_pcap(
                pcap_path=pcap_path,
                extract_audio=extract_audio,
                analyze_signaling=True
            )
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(run_analysis())
        loop.close()
        
        # Trigger audio processing if audio extracted
        if extract_audio and result.get("audio_extraction", {}).get("wav_files"):
            for wav_file in result["audio_extraction"]["wav_files"]:
                process_audio.delay(wav_file)
        
        return {
            "status": "completed",
            "pcap_file": pcap_path,
            "streams_found": len(result.get("audio_extraction", {}).get("streams", [])),
            "security_findings": len(result.get("security_findings", [])),
            "task_id": analyze_pcap.request.id
        }
        
    except Exception as e:
        logger.error(f"PCAP analysis failed for {pcap_path}: {e}")
        return {
            "status": "failed",
            "pcap_file": pcap_path,
            "error": str(e),
            "task_id": analyze_pcap.request.id
        }

@shared_task(name="workers.tasks.process_audio", queue="gpu_tasks")
def process_audio(audio_file: str, analysis_types: List[str] = None):
    """Celery task for audio processing (GPU intensive)"""
    try:
        if analysis_types is None:
            analysis_types = ["speech_to_text", "speaker_diarization"]
        
        async def run_processing():
            with open(audio_file, 'rb') as f:
                audio_data = f.read()
            
            return await audio_pipeline.analyze_audio(
                audio_data,
                analysis_types=analysis_types,
                source="pcap"
            )
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(run_processing())
        loop.close()
        
        # Extract security insights
        security_flags = result.metadata.get("security_flags", [])
        if security_flags:
            logger.warning(f"Security flags found in audio: {len(security_flags)}")
        
        return {
            "status": "completed",
            "audio_file": audio_file,
            "transcript_length": len(result.transcript),
            "speakers_count": len(result.speakers),
            "security_flags_count": len(security_flags),
            "processing_time": result.processing_time,
            "task_id": process_audio.request.id
        }
        
    except Exception as e:
        logger.error(f"Audio processing failed for {audio_file}: {e}")
        return {
            "status": "failed",
            "audio_file": audio_file,
            "error": str(e),
            "task_id": process_audio.request.id
        }

@shared_task(name="workers.tasks.transcribe_audio", queue="gpu_tasks")
def transcribe_audio(audio_file: str, language: str = "en"):
    """Specialized task for audio transcription only"""
    try:
        async def run_transcription():
            with open(audio_file, 'rb') as f:
                audio_data = f.read()
            
            # Load and transcribe
            import whisper
            import tempfile
            
            model = whisper.load_model(
                "large-v3",
                device="cuda" if torch.cuda.is_available() else "cpu"
            )
            
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
                tmp.write(audio_data)
                tmp_path = tmp.name
            
            try:
                result = model.transcribe(
                    tmp_path,
                    language=language,
                    task="transcribe",
                    fp16=torch.cuda.is_available()
                )
                
                return {
                    "text": result["text"],
                    "segments": result["segments"],
                    "language": result.get("language", language)
                }
            finally:
                os.unlink(tmp_path)
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(run_transcription())
        loop.close()
        
        return {
            "status": "completed",
            "audio_file": audio_file,
            "transcript": result["text"],
            "segments_count": len(result["segments"]),
            "language": result["language"],
            "task_id": transcribe_audio.request.id
        }
        
    except Exception as e:
        logger.error(f"Transcription failed for {audio_file}: {e}")
        return {
            "status": "failed",
            "audio_file": audio_file,
            "error": str(e),
            "task_id": transcribe_audio.request.id
        }

@shared_task(name="workers.tasks.diarize_speakers", queue="gpu_tasks")
def diarize_speakers(audio_file: str):
    """Specialized task for speaker diarization only"""
    try:
        async def run_diarization():
            with open(audio_file, 'rb') as f:
                audio_data = f.read()
            
            import tempfile
            from pyannote.audio import Pipeline
            
            pipeline = Pipeline.from_pretrained(
                "pyannote/speaker-diarization-3.1",
                use_auth_token=os.getenv("HUGGINGFACE_TOKEN"),
                cache_dir="/models/pyannote"
            )
            
            with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
                tmp.write(audio_data)
                tmp_path = tmp.name
            
            try:
                diarization = pipeline(tmp_path)
                
                speakers = []
                for turn, _, speaker in diarization.itertracks(yield_label=True):
                    speakers.append({
                        "speaker": speaker,
                        "start": float(turn.start),
                        "end": float(turn.end),
                        "duration": float(turn.end - turn.start)
                    })
                
                return {
                    "speakers": speakers,
                    "unique_speakers": len(set([s["speaker"] for s in speakers])),
                    "total_duration": sum([s["duration"] for s in speakers])
                }
            finally:
                os.unlink(tmp_path)
        
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        result = loop.run_until_complete(run_diarization())
        loop.close()
        
        return {
            "status": "completed",
            "audio_file": audio_file,
            "speakers": result["speakers"],
            "unique_speakers": result["unique_speakers"],
            "total_duration": result["total_duration"],
            "task_id": diarize_speakers.request.id
        }
        
    except Exception as e:
        logger.error(f"Speaker diarization failed for {audio_file}: {e}")
        return {
            "status": "failed",
            "audio_file": audio_file,
            "error": str(e),
            "task_id": diarize_speakers.request.id
        }

@shared_task(name="workers.tasks.batch_scan", queue="cpu_tasks")
def batch_scan(targets: List[str], scan_config: Dict[str, Any]):
    """Batch scan multiple targets"""
    try:
        # Create group of scan tasks
        tasks = group(
            scan_target.s(target, scan_config.get("scan_type", "default"), 
                         scan_config.get("ports", "1-10000"))
            for target in targets
        )
        
        # Execute all scans in parallel
        result = tasks.apply_async()
        
        return {
            "status": "started",
            "task_group_id": result.id,
            "targets_count": len(targets),
            "scan_config": scan_config,
            "parent_task_id": batch_scan.request.id
        }
        
    except Exception as e:
        logger.error(f"Batch scan failed: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "parent_task_id": batch_scan.request.id
        }

@shared_task(name="workers.tasks.scheduled_vuln_scan", queue="cpu_tasks")
def scheduled_vuln_scan():
    """Scheduled task for daily vulnerability scanning"""
    try:
        # Read targets from scope file
        scope_file = os.getenv("SCOPE_FILE", "/etc/overwatch/scope.txt")
        
        with open(scope_file, 'r') as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        
        logger.info(f"Starting scheduled vulnerability scan for {len(targets)} targets")
        
        # Run vulnerability scans
        results = []
        for target in targets:
            try:
                async def run_vuln_scan():
                    return await nmap_scanner.vulnerability_scan(target)
                
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                result = loop.run_until_complete(run_vuln_scan())
                loop.close()
                
                results.append({
                    "target": target,
                    "findings_count": len(result.get("findings", [])),
                    "vulnerabilities": [f for f in result.get("findings", []) 
                                      if f.get("severity") in ["high", "critical"]]
                })
                
                # Store results
                store_scan_result.delay(target, result)
                
            except Exception as e:
                logger.error(f"Vuln scan failed for {target}: {e}")
                results.append({
                    "target": target,
                    "error": str(e)
                })
        
        # Send notification if critical vulnerabilities found
        critical_vulns = sum(len(r.get("vulnerabilities", [])) for r in results)
        if critical_vulns > 0:
            send_alert.delay(
                f"Critical vulnerabilities found: {critical_vulns}",
                "high"
            )
        
        return {
            "status": "completed",
            "targets_scanned": len(targets),
            "critical_vulnerabilities": critical_vulns,
            "results": results,
            "task_id": scheduled_vuln_scan.request.id
        }
        
    except Exception as e:
        logger.error(f"Scheduled vuln scan failed: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "task_id": scheduled_vuln_scan.request.id
        }

@shared_task(name="workers.tasks.scheduled_ss7_test", queue="cpu_tasks")
def scheduled_ss7_test():
    """Scheduled task for SS7 security testing"""
    try:
        # Read SS7 test targets from config
        ss7_targets = os.getenv("SS7_TEST_TARGETS", "").split(",")
        ss7_targets = [t.strip() for t in ss7_targets if t.strip()]
        
        if not ss7_targets:
            return {"status": "skipped", "reason": "No SS7 targets configured"}
        
        logger.info(f"Starting scheduled SS7 test for {len(ss7_targets)} targets")
        
        results = []
        for target in ss7_targets:
            try:
                async def run_ss7_test():
                    return await tsf_engine.test_ss7_security(target, "sri")
                
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                result = loop.run_until_complete(run_ss7_test())
                loop.close()
                
                results.append({
                    "target": target,
                    "security_assessment": result.get("security_assessment"),
                    "vulnerabilities_found": len(result.get("vulnerabilities_found", []))
                })
                
                # Alert if vulnerable
                if result.get("security_assessment") == "vulnerable":
                    send_alert.delay(
                        f"SS7 vulnerability detected on {target}",
                        "critical"
                    )
                
            except Exception as e:
                logger.error(f"SS7 test failed for {target}: {e}")
                results.append({
                    "target": target,
                    "error": str(e)
                })
        
        return {
            "status": "completed",
            "targets_tested": len(ss7_targets),
            "vulnerable_targets": len([r for r in results if r.get("security_assessment") == "vulnerable"]),
            "results": results,
            "task_id": scheduled_ss7_test.request.id
        }
        
    except Exception as e:
        logger.error(f"Scheduled SS7 test failed: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "task_id": scheduled_ss7_test.request.id
        }

@shared_task(name="workers.tasks.cleanup_old_results", queue="cpu_tasks")
def cleanup_old_results(days_to_keep: int = 7):
    """Cleanup old scan results and files"""
    try:
        from datetime import datetime, timedelta
        
        cutoff_date = datetime.utcnow() - timedelta(days=days_to_keep)
        
        # Cleanup directories
        data_dirs = [
            "/data/pcaps",
            "/data/audio",
            "/data/transcripts",
            "/data/exports"
        ]
        
        deleted_files = 0
        deleted_dirs = 0
        
        for data_dir in data_dirs:
            if os.path.exists(data_dir):
                for item in Path(data_dir).glob("*"):
                    if item.is_file():
                        # Check file age
                        file_time = datetime.fromtimestamp(item.stat().st_mtime)
                        if file_time < cutoff_date:
                            item.unlink()
                            deleted_files += 1
                    elif item.is_dir():
                        # Check directory age
                        dir_time = datetime.fromtimestamp(item.stat().st_mtime)
                        if dir_time < cutoff_date:
                            shutil.rmtree(item)
                            deleted_dirs += 1
        
        # Cleanup Elasticsearch indices older than cutoff
        try:
            from elasticsearch import Elasticsearch
            
            es = Elasticsearch(
                [os.getenv("ELASTICSEARCH_URL", "http://elasticsearch:9200")],
                verify_certs=False
            )
            
            # Delete old indices
            indices = es.indices.get_alias(index="scan-results-*")
            for index_name in indices:
                # Extract date from index name
                try:
                    index_date_str = index_name.split("-")[-1]
                    index_date = datetime.strptime(index_date_str, "%Y.%m.%d")
                    
                    if index_date < cutoff_date:
                        es.indices.delete(index=index_name)
                        logger.info(f"Deleted old index: {index_name}")
                except:
                    pass
                    
        except Exception as e:
            logger.error(f"Elasticsearch cleanup failed: {e}")
        
        logger.info(f"Cleanup completed: {deleted_files} files, {deleted_dirs} directories removed")
        
        return {
            "status": "completed",
            "deleted_files": deleted_files,
            "deleted_dirs": deleted_dirs,
            "cutoff_date": cutoff_date.isoformat(),
            "task_id": cleanup_old_results.request.id
        }
        
    except Exception as e:
        logger.error(f"Cleanup failed: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "task_id": cleanup_old_results.request.id
        }

@shared_task(name="workers.tasks.backup_database", queue="cpu_tasks")
def backup_database():
    """Backup PostgreSQL database"""
    try:
        import subprocess
        from datetime import datetime
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_file = f"/data/backups/overwatch_backup_{timestamp}.sql"
        
        # Ensure backup directory exists
        os.makedirs("/data/backups", exist_ok=True)
        
        # Get database credentials
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            return {"status": "failed", "error": "DATABASE_URL not set"}
        
        # Parse database URL
        import re
        match = re.match(r"postgresql://(\w+):([^@]+)@([^:]+):(\d+)/(\w+)", db_url)
        if not match:
            return {"status": "failed", "error": "Invalid DATABASE_URL format"}
        
        username, password, host, port, database = match.groups()
        
        # Set PGPASSWORD environment variable
        env = os.environ.copy()
        env["PGPASSWORD"] = password
        
        # Run pg_dump
        cmd = [
            "pg_dump",
            "-h", host,
            "-p", port,
            "-U", username,
            "-d", database,
            "-F", "c",  # Custom format
            "-f", backup_file
        ]
        
        result = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True
        )
        
        if result.returncode == 0:
            # Compress backup
            subprocess.run(["gzip", "-f", backup_file])
            
            # Keep only last 7 backups
            backup_dir = "/data/backups"
            backups = sorted(Path(backup_dir).glob("*.sql.gz"))
            if len(backups) > 7:
                for old_backup in backups[:-7]:
                    old_backup.unlink()
            
            logger.info(f"Database backup completed: {backup_file}.gz")
            
            return {
                "status": "completed",
                "backup_file": f"{backup_file}.gz",
                "size_mb": os.path.getsize(f"{backup_file}.gz") / (1024 * 1024),
                "task_id": backup_database.request.id
            }
        else:
            logger.error(f"Database backup failed: {result.stderr}")
            return {
                "status": "failed",
                "error": result.stderr,
                "task_id": backup_database.request.id
            }
        
    except Exception as e:
        logger.error(f"Database backup failed: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "task_id": backup_database.request.id
        }

@shared_task(name="workers.tasks.send_alert", queue="cpu_tasks")
def send_alert(message: str, severity: str = "medium"):
    """Send alert notification"""
    try:
        # Configure alert channels
        alert_channels = os.getenv("ALERT_CHANNELS", "log,email").split(",")
        
        alert_data = {
            "message": message,
            "severity": severity,
            "timestamp": datetime.utcnow().isoformat(),
            "task_id": send_alert.request.id
        }
        
        # Log alert
        if "log" in alert_channels:
            if severity == "critical":
                logger.critical(f"ALERT: {message}")
            elif severity == "high":
                logger.error(f"ALERT: {message}")
            else:
                logger.warning(f"ALERT: {message}")
        
        # Email alert
        if "email" in alert_channels:
            send_email_alert.delay(message, severity)
        
        # Webhook alert
        if "webhook" in alert_channels:
            send_webhook_alert.delay(message, severity)
        
        # Store alert in database
        store_alert.delay(alert_data)
        
        return {
            "status": "sent",
            "message": message,
            "severity": severity,
            "channels": alert_channels,
            "task_id": send_alert.request.id
        }
        
    except Exception as e:
        logger.error(f"Alert sending failed: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "task_id": send_alert.request.id
        }

@shared_task(name="workers.tasks.store_scan_result")
def store_scan_result(target: str, result: Dict[str, Any]):
    """Store scan result in database"""
    try:
        from sqlalchemy import create_engine, text
        from sqlalchemy.orm import sessionmaker
        
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            logger.error("DATABASE_URL not set")
            return
        
        engine = create_engine(db_url)
        Session = sessionmaker(bind=engine)
        session = Session()
        
        # Store result
        query = text("""
            INSERT INTO scan_results (target, result, findings_count, timestamp)
            VALUES (:target, :result, :findings_count, NOW())
        """)
        
        session.execute(query, {
            "target": target,
            "result": json.dumps(result),
            "findings_count": len(result.get("findings", []))
        })
        
        session.commit()
        session.close()
        
        logger.info(f"Stored scan result for {target}")
        
    except Exception as e:
        logger.error(f"Failed to store scan result: {e}")

@shared_task(name="workers.tasks.store_alert")
def store_alert(alert_data: Dict[str, Any]):
    """Store alert in database"""
    try:
        from sqlalchemy import create_engine, text
        
        db_url = os.getenv("DATABASE_URL")
        if not db_url:
            logger.error("DATABASE_URL not set")
            return
        
        engine = create_engine(db_url)
        
        query = text("""
            INSERT INTO alerts (message, severity, data, timestamp)
            VALUES (:message, :severity, :data, :timestamp)
        """)
        
        with engine.connect() as conn:
            conn.execute(query, {
                "message": alert_data["message"],
                "severity": alert_data["severity"],
                "data": json.dumps(alert_data),
                "timestamp": alert_data["timestamp"]
            })
            conn.commit()
        
        logger.info(f"Stored alert: {alert_data['message']}")
        
    except Exception as e:
        logger.error(f"Failed to store alert: {e}")

@shared_task(name="workers.tasks.send_email_alert")
def send_email_alert(message: str, severity: str):
    """Send email alert"""
    try:
        import smtplib
        from email.mime.text import MIMEText
        from email.mime.multipart import MIMEMultipart
        
        smtp_server = os.getenv("SMTP_SERVER", "smtp.gmail.com")
        smtp_port = int(os.getenv("SMTP_PORT", 587))
        smtp_user = os.getenv("SMTP_USER")
        smtp_password = os.getenv("SMTP_PASSWORD")
        alert_recipients = os.getenv("ALERT_RECIPIENTS", "").split(",")
        
        if not all([smtp_user, smtp_password, alert_recipients]):
            logger.warning("Email alert not configured")
            return
        
        # Create message
        msg = MIMEMultipart()
        msg['From'] = smtp_user
        msg['To'] = ", ".join(alert_recipients)
        msg['Subject'] = f"[OVERWATCH {severity.upper()}] Security Alert"
        
        body = f"""
        Security Alert from OVERWATCH Platform
        
        Severity: {severity.upper()}
        Time: {datetime.utcnow().isoformat()}
        Message: {message}
        
        This is an automated alert from the OVERWATCH intelligence platform.
        """
        
        msg.attach(MIMEText(body, 'plain'))
        
        # Send email
        with smtplib.SMTP(smtp_server, smtp_port) as server:
            server.starttls()
            server.login(smtp_user, smtp_password)
            server.send_message(msg)
        
        logger.info(f"Email alert sent: {message}")
        
    except Exception as e:
        logger.error(f"Email alert failed: {e}")

@shared_task(name="workers.tasks.send_webhook_alert")
def send_webhook_alert(message: str, severity: str):
    """Send webhook alert"""
    try:
        import requests
        
        webhook_url = os.getenv("WEBHOOK_URL")
        if not webhook_url:
            logger.warning("Webhook URL not configured")
            return
        
        payload = {
            "text": f"[{severity.upper()}] {message}",
            "timestamp": datetime.utcnow().isoformat(),
            "source": "overwatch"
        }
        
        response = requests.post(webhook_url, json=payload, timeout=5)
        
        if response.status_code == 200:
            logger.info(f"Webhook alert sent: {message}")
        else:
            logger.error(f"Webhook failed: {response.status_code} - {response.text}")
            
    except Exception as e:
        logger.error(f"Webhook alert failed: {e}")

@shared_task(name="workers.tasks.health_check", queue="cpu_tasks")
def health_check():
    """System health check task"""
    try:
        health_status = {
            "timestamp": datetime.utcnow().isoformat(),
            "services": {},
            "disk_usage": {},
            "memory_usage": {},
            "tasks": {}
        }
        
        # Check service status
        services = [
            ("postgres", 5432),
            ("redis", 6379),
            ("elasticsearch", 9200),
            ("api", 8000)
        ]
        
        import socket
        
        for service, port in services:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex(('localhost', port))
                health_status["services"][service] = "up" if result == 0 else "down"
                sock.close()
            except:
                health_status["services"][service] = "down"
        
        # Check disk usage
        import shutil
        
        for mount in ["/", "/data", "/models"]:
            try:
                usage = shutil.disk_usage(mount)
                health_status["disk_usage"][mount] = {
                    "total_gb": usage.total / (1024**3),
                    "used_gb": usage.used / (1024**3),
                    "free_gb": usage.free / (1024**3),
                    "percent_used": (usage.used / usage.total) * 100
                }
            except:
                health_status["disk_usage"][mount] = "unavailable"
        
        # Check memory usage
        try:
            import psutil
            memory = psutil.virtual_memory()
            health_status["memory_usage"] = {
                "total_gb": memory.total / (1024**3),
                "available_gb": memory.available / (1024**3),
                "percent_used": memory.percent,
                "free_gb": memory.free / (1024**3)
            }
        except:
            health_status["memory_usage"] = "unavailable"
        
        # Check Celery task queue
        try:
            from celery.result import AsyncResult
            from workers.celery_app import app
            
            inspector = app.control.inspect()
            active_tasks = inspector.active() or {}
            scheduled_tasks = inspector.scheduled() or {}
            reserved_tasks = inspector.reserved() or {}
            
            health_status["tasks"] = {
                "active": sum(len(tasks) for tasks in active_tasks.values()),
                "scheduled": sum(len(tasks) for tasks in scheduled_tasks.values()),
                "reserved": sum(len(tasks) for tasks in reserved_tasks.values())
            }
        except:
            health_status["tasks"] = "unavailable"
        
        # Store health check result
        try:
            from elasticsearch import Elasticsearch
            
            es = Elasticsearch(
                [os.getenv("ELASTICSEARCH_URL", "http://elasticsearch:9200")],
                verify_certs=False
            )
            
            es.index(
                index="overwatch-health",
                document=health_status,
                id=f"health_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
            )
        except Exception as e:
            logger.error(f"Failed to store health check: {e}")
        
        # Send alert if any service is down
        down_services = [s for s, status in health_status["services"].items() 
                        if status == "down"]
        if down_services:
            send_alert.delay(
                f"Services down: {', '.join(down_services)}",
                "high"
            )
        
        return health_status
        
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return {
            "status": "failed",
            "error": str(e),
            "timestamp": datetime.utcnow().isoformat()
        }

