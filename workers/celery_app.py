from celery import Celery
from celery.schedules import crontab
import os
from datetime import timedelta

# Redis configuration
redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")

# Create Celery app
app = Celery(
    "overwatch",
    broker=redis_url,
    backend=redis_url,
    include=["workers.tasks"]
)

# Configuration
app.conf.update(
    # Task settings
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    
    # Worker settings
    worker_prefetch_multiplier=1,
    worker_max_tasks_per_child=1000,
    worker_concurrency=4,
    
    # Result settings
    result_expires=3600,  # 1 hour
    
    # Queue routing
    task_routes={
        "workers.tasks.scan_target": {"queue": "cpu_tasks"},
        "workers.tasks.exploit_target": {"queue": "cpu_tasks"},
        "workers.tasks.analyze_pcap": {"queue": "cpu_tasks"},
        "workers.tasks.process_audio": {"queue": "gpu_tasks"},
        "workers.tasks.transcribe_audio": {"queue": "gpu_tasks"},
        "workers.tasks.diarize_speakers": {"queue": "gpu_tasks"},
    },
    
    # Beat schedule
    beat_schedule={
        # Daily vulnerability scan
        "daily-vuln-scan": {
            "task": "workers.tasks.scheduled_vuln_scan",
            "schedule": crontab(hour=2, minute=0),  # 2 AM daily
            "args": ()
        },
        
        # Hourly SS7 security test
        "hourly-ss7-test": {
            "task": "workers.tasks.scheduled_ss7_test",
            "schedule": crontab(minute=0),  # Every hour
            "args": ()
        },
        
        # Cleanup old results every 6 hours
        "cleanup-old-results": {
            "task": "workers.tasks.cleanup_old_results",
            "schedule": crontab(hour="*/6"),  # Every 6 hours
            "args": (7,)  # Keep 7 days of data
        },
        
        # Backup database daily
        "daily-backup": {
            "task": "workers.tasks.backup_database",
            "schedule": crontab(hour=3, minute=0),  # 3 AM daily
            "args": ()
        },
    }
)

# Optional: Configure monitoring with Flower
app.conf.update(
    flower=True,
    flower_port=5555,
    flower_address="0.0.0.0",
    flower_basic_auth=["admin:overwatch"],
)

if __name__ == "__main__":
    app.start()
