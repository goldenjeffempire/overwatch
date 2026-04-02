import subprocess
import json
import xml.etree.ElementTree as ET
import hashlib
import logging
from datetime import datetime
from typing import Dict, List, Any, Optional
import os
from cryptography.fernet import Fernet
import base64
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import hashlib

class ToolWrapper:
    """Base class for all security tool wrappers"""
    
    def __init__(self, tool_name: str, config: Dict[str, Any]):
        self.tool_name = tool_name
        self.config = config
        self.logger = logging.getLogger(f"overwatch.{tool_name}")
        self.audit_log = []
        
        # Initialize encryption for sensitive data
        self.cipher = self._init_cipher()
    
    def _init_cipher(self):
        """Initialize AES-256 encryption"""
        key = os.getenv('ENCRYPTION_KEY', 'default-32-byte-key-for-aes-256-cbc-mode')
        if len(key) < 32:
            key = key.ljust(32, '0')[:32]
        return AES.new(key.encode(), AES.MODE_CBC, iv=key[:16].encode())
    
    def encrypt_data(self, data: str) -> str:
        """Encrypt sensitive data using AES-256"""
        encrypted = self.cipher.encrypt(pad(data.encode(), AES.block_size))
        return base64.b64encode(encrypted).decode()
    
    def decrypt_data(self, encrypted_data: str) -> str:
        """Decrypt AES-256 encrypted data"""
        decrypted = self.cipher.decrypt(base64.b64decode(encrypted_data))
        return unpad(decrypted, AES.block_size).decode()
    
    def check_scope(self, target: str) -> bool:
        """Validate target is within authorized scope"""
        scope_file = os.getenv('SCOPE_FILE', '/etc/overwatch/scope.txt')
        
        try:
            with open(scope_file, 'r') as f:
                authorized_targets = [line.strip() for line in f if line.strip()]
            
            # Check CIDR ranges and wildcards
            for authorized in authorized_targets:
                if authorized.endswith('/24'):
                    # Simple CIDR check (simplified)
                    base_network = authorized.split('/')[0].rsplit('.', 1)[0]
                    if target.startswith(base_network):
                        return True
                elif '*' in authorized:
                    # Wildcard matching
                    auth_pattern = authorized.replace('.', '\\.').replace('*', '.*')
                    import re
                    if re.match(auth_pattern, target):
                        return True
                elif target == authorized:
                    return True
        except FileNotFoundError:
            self.logger.warning(f"Scope file not found: {scope_file}")
            return True  # Allow if no scope file
        
        self.logger.error(f"Target {target} not in scope")
        return False
    
    def execute_shell(self, command: List[str], timeout: int = 300) -> Dict[str, Any]:
        """Execute shell command with timeout and audit logging"""
        if not self.check_scope(command[-1] if command else ""):
            return {"error": "Target out of scope", "status": "blocked"}
        
        try:
            self.logger.info(f"Executing: {' '.join(command)}")
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False
            )
            
            output = {
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode,
                "command": ' '.join(command),
                "timestamp": datetime.utcnow().isoformat()
            }
            
            self.log_audit("shell_execution", output)
            return output
            
        except subprocess.TimeoutExpired:
            error_msg = f"Command timeout after {timeout}s"
            self.logger.error(error_msg)
            return {"error": error_msg, "status": "timeout"}
        except Exception as e:
            error_msg = f"Execution failed: {str(e)}"
            self.logger.error(error_msg)
            return {"error": error_msg, "status": "failed"}
    
    def log_audit(self, action: str, data: Dict[str, Any]):
        """Log actions for audit trail"""
        audit_entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "tool": self.tool_name,
            "action": action,
            "data": data,
            "user": os.getenv('USER', 'unknown'),
            "session_id": hashlib.sha256(str(datetime.now()).encode()).hexdigest()[:16]
        }
        
        # Encrypt sensitive fields in audit data
        if 'target' in data:
            audit_entry['data']['target'] = self.encrypt_data(data['target'])
        
        self.audit_log.append(audit_entry)
        
        # Send to centralized logging (Elasticsearch)
        try:
            import requests
            es_url = os.getenv('ELASTICSEARCH_URL', 'http://elasticsearch:9200')
            requests.post(
                f"{es_url}/overwatch-audit/_doc",
                json=audit_entry,
                timeout=2
            )
        except:
            pass  # Fail silently if ES unavailable


class FindingParser:
    """Normalize various tool outputs into unified schema"""
    
    UNIFIED_SCHEMA = {
        "id": str,
        "timestamp": str,
        "tool": str,
        "severity": str,  # critical, high, medium, low, info
        "category": str,  # recon, vuln, exploit, etc.
        "title": str,
        "description": str,
        "target": str,
        "port": Optional[int],
        "protocol": str,
        "evidence": Dict[str, Any],
        "cve": Optional[List[str]],
        "cvss": Optional[float],
        "remediation": str,
        "references": List[str],
        "raw_data": Dict[str, Any]
    }
    
    @staticmethod
    def parse_nmap_xml(xml_content: str) -> List[Dict[str, Any]]:
        """Parse Nmap XML output"""
        findings = []
        try:
            root = ET.fromstring(xml_content)
            
            for host in root.findall('host'):
                ip = host.find('address').get('addr')
                
                # Host status
                status = host.find('status').get('state')
                if status == 'up':
                    findings.append({
                        "id": f"nmap-host-{hashlib.md5(ip.encode()).hexdigest()[:8]}",
                        "timestamp": datetime.utcnow().isoformat(),
                        "tool": "nmap",
                        "severity": "info",
                        "category": "recon",
                        "title": f"Host Discovery: {ip}",
                        "description": f"Host {ip} is online",
                        "target": ip,
                        "port": None,
                        "protocol": "icmp",
                        "evidence": {"status": status},
                        "cve": None,
                        "cvss": None,
                        "remediation": "",
                        "references": [],
                        "raw_data": {"xml": xml_content[:500]}
                    })
                
                # Port scanning results
                ports = host.find('ports')
                if ports:
                    for port in ports.findall('port'):
                        port_id = port.get('portid')
                        state = port.find('state').get('state')
                        service = port.find('service')
                        service_name = service.get('name') if service else 'unknown'
                        
                        severity = "low"
                        if state == 'open':
                            if int(port_id) < 1024:
                                severity = "medium"
                            if service_name in ['http', 'https', 'ssh', 'rdp']:
                                severity = "high"
                        
                        findings.append({
                            "id": f"nmap-port-{ip}-{port_id}",
                            "timestamp": datetime.utcnow().isoformat(),
                            "tool": "nmap",
                            "severity": severity,
                            "category": "recon",
                            "title": f"Open Port: {port_id}/{service_name} on {ip}",
                            "description": f"Port {port_id} ({service_name}) is {state}",
                            "target": ip,
                            "port": int(port_id),
                            "protocol": service_name,
                            "evidence": {
                                "state": state,
                                "service": service_name,
                                "product": service.get('product') if service else None
                            },
                            "cve": None,
                            "cvss": None,
                            "remediation": f"Review necessity of open port {port_id}",
                            "references": [],
                            "raw_data": {"port_info": port.attrib}
                        })
                        
        except Exception as e:
            logging.error(f"Nmap XML parsing failed: {e}")
        
        return findings
    
    @staticmethod
    def parse_json_output(json_content: str, tool_name: str) -> List[Dict[str, Any]]:
        """Parse generic JSON tool output"""
        findings = []
        try:
            data = json.loads(json_content)
            
            # Handle different tool formats
            if tool_name == "metasploit":
                for vuln in data.get('vulnerabilities', []):
                    findings.append({
                        "id": f"msf-{vuln.get('name', 'unknown')}",
                        "timestamp": datetime.utcnow().isoformat(),
                        "tool": "metasploit",
                        "severity": vuln.get('rank', 'normal'),
                        "category": "exploitation",
                        "title": vuln.get('name', 'Unknown Vulnerability'),
                        "description": vuln.get('description', ''),
                        "target": vuln.get('target', ''),
                        "port": vuln.get('port'),
                        "protocol": vuln.get('proto', 'tcp'),
                        "evidence": vuln,
                        "cve": vuln.get('cves', []),
                        "cvss": vuln.get('cvss_score'),
                        "remediation": vuln.get('solution', 'Apply patches'),
                        "references": vuln.get('references', []),
                        "raw_data": vuln
                    })
            
            elif tool_name == "tsf_engine":
                # TSF specific parsing
                for call in data.get('calls', []):
                    findings.append({
                        "id": f"tsf-call-{call.get('call_id', 'unknown')}",
                        "timestamp": call.get('timestamp'),
                        "tool": "tsf_engine",
                        "severity": "high" if call.get('suspicious') else "medium",
                        "category": "telecom",
                        "title": f"Call Analysis: {call.get('caller')} -> {call.get('callee')}",
                        "description": call.get('transcript', 'No transcript'),
                        "target": call.get('imsi', ''),
                        "port": None,
                        "protocol": "sip" if 'sip' in call else 'ss7',
                        "evidence": call,
                        "cve": None,
                        "cvss": None,
                        "remediation": "Investigate suspicious call patterns",
                        "references": [],
                        "raw_data": call
                    })
            
            # Generic fallback
            else:
                findings.append({
                    "id": f"{tool_name}-{hashlib.md5(json_content.encode()).hexdigest()[:8]}",
                    "timestamp": datetime.utcnow().isoformat(),
                    "tool": tool_name,
                    "severity": data.get('severity', 'medium'),
                    "category": data.get('category', 'scanning'),
                    "title": data.get('title', 'Scan Result'),
                    "description": json.dumps(data)[:500],
                    "target": data.get('target', ''),
                    "port": data.get('port'),
                    "protocol": data.get('protocol', 'tcp'),
                    "evidence": data,
                    "cve": data.get('cves', []),
                    "cvss": data.get('cvss_score'),
                    "remediation": data.get('remediation', ''),
                    "references": data.get('references', []),
                    "raw_data": data
                })
                
        except Exception as e:
            logging.error(f"JSON parsing failed for {tool_name}: {e}")
        
        return findings
    
    @staticmethod
    def normalize(findings: List[Dict], tool_name: str) -> List[Dict]:
        """Ensure all findings match unified schema"""
        normalized = []
        
        for finding in findings:
            # Ensure all schema fields exist
            normalized_finding = {}
            for field, field_type in FindingParser.UNIFIED_SCHEMA.items():
                if field in finding:
                    normalized_finding[field] = finding[field]
                else:
                    # Provide defaults
                    if field == "id":
                        normalized_finding[field] = f"{tool_name}-{hashlib.md5(str(finding).encode()).hexdigest()[:8]}"
                    elif field == "timestamp":
                        normalized_finding[field] = datetime.utcnow().isoformat()
                    elif field == "tool":
                        normalized_finding[field] = tool_name
                    elif field_type == list:
                        normalized_finding[field] = []
                    elif field_type == dict:
                        normalized_finding[field] = {}
                    elif field_type == Optional[int]:
                        normalized_finding[field] = None
                    else:
                        normalized_finding[field] = ""
            
            normalized.append(normalized_finding)
        
        return normalized
