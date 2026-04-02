import subprocess
import json
import xml.etree.ElementTree as ET
from typing import Dict, List, Any, Optional
from pathlib import Path
import tempfile
import asyncio
from app.sdk.base import ToolWrapper, FindingParser

class NmapWrapper(ToolWrapper):
    """Advanced Nmap scanner with multiple scanning techniques"""
    
    SCAN_TECHNIQUES = {
        "tcp_syn": "-sS",
        "tcp_connect": "-sT",
        "udp": "-sU",
        "ack": "-sA",
        "window": "-sW",
        "maimon": "-sM",
        "null": "-sN",
        "fin": "-sF",
        "xmas": "-sX",
        "idle": "-sI",
        "ip_protocol": "-sO"
    }
    
    def __init__(self):
        super().__init__("nmap", {
            "path": "/usr/bin/nmap",
            "default_timing": "-T4",
            "default_ports": "1-10000",
            "script_categories": ["default", "discovery", "vuln", "exploit", "auth"]
        })
        
    async def scan(self, target: str, scan_type: str = "default", 
                   ports: Optional[str] = None, 
                   scripts: Optional[List[str]] = None,
                   output_format: str = "xml") -> Dict[str, Any]:
        """
        Perform Nmap scan with various techniques
        
        Args:
            target: IP address or hostname
            scan_type: One of tcp_syn, udp, etc.
            ports: Port range (default: 1-10000)
            scripts: NSE scripts to run
            output_format: xml or json
        
        Returns:
            Scan results with findings
        """
        if not self.check_scope(target):
            return {"error": "Target out of scope", "status": "blocked"}
        
        # Build command
        cmd = [self.config["path"], self.config["default_timing"]]
        
        # Add scan technique
        if scan_type in self.SCAN_TECHNIQUES:
            cmd.append(self.SCAN_TECHNIQUES[scan_type])
        
        # Add port specification
        ports = ports or self.config["default_ports"]
        cmd.extend(["-p", ports])
        
        # Add scripts
        if scripts:
            script_arg = ",".join(scripts)
            cmd.extend(["--script", script_arg])
        else:
            cmd.append("-sC")  # Default scripts
        
        # Add service version detection
        cmd.append("-sV")
        
        # Add OS detection
        cmd.append("-O")
        
        # Add output options
        output_file = tempfile.NamedTemporaryFile(suffix=f".{output_format}", delete=False)
        cmd.extend(["-o" + output_format.upper(), output_file.name])
        
        # Add target
        cmd.append(target)
        
        # Execute scan
        self.logger.info(f"Starting Nmap scan: {' '.join(cmd)}")
        result = await asyncio.to_thread(self.execute_shell, cmd, timeout=3600)
        
        if "error" in result:
            return result
        
        # Parse results
        try:
            with open(output_file.name, 'r') as f:
                output_content = f.read()
            
            if output_format == "xml":
                findings = FindingParser.parse_nmap_xml(output_content)
            elif output_format == "json":
                findings = FindingParser.parse_json_output(output_content, "nmap")
            else:
                findings = []
            
            # Clean up temp file
            Path(output_file.name).unlink()
            
            # Enrich findings with additional data
            enriched_findings = self._enrich_findings(findings, target)
            
            return {
                "status": "completed",
                "target": target,
                "scan_type": scan_type,
                "ports_scanned": ports,
                "findings_count": len(enriched_findings),
                "findings": enriched_findings,
                "raw_output": output_content[:1000]  # First 1000 chars
            }
            
        except Exception as e:
            self.logger.error(f"Nmap result parsing failed: {e}")
            return {"error": f"Parsing failed: {str(e)}", "status": "failed"}
    
    def _enrich_findings(self, findings: List[Dict], target: str) -> List[Dict]:
        """Add additional intelligence to Nmap findings"""
        enriched = []
        
        for finding in findings:
            # Add CVE information based on service versions
            if finding.get("port") and finding.get("evidence", {}).get("product"):
                cves = self._get_cves_for_service(
                    finding["evidence"]["product"],
                    finding["evidence"].get("version")
                )
                if cves:
                    finding["cve"] = cves
                    finding["severity"] = "high" if len(cves) > 0 else finding["severity"]
            
            # Add remediation suggestions
            finding["remediation"] = self._get_remediation(
                finding.get("port"),
                finding.get("protocol"),
                finding.get("severity")
            )
            
            # Add exploit references
            if finding["severity"] in ["high", "critical"]:
                finding["references"] = self._get_exploit_references(
                    finding.get("cve", []),
                    finding.get("evidence", {}).get("product")
                )
            
            enriched.append(finding)
        
        return enriched
    
    def _get_cves_for_service(self, product: str, version: Optional[str]) -> List[str]:
        """Look up CVEs for specific service versions"""
        # This would integrate with a CVE database
        # For now, return mock data
        cve_map = {
            "Apache": ["CVE-2021-41773", "CVE-2021-42013"],
            "OpenSSH": ["CVE-2021-41617"],
            "Samba": ["CVE-2021-44142"],
            "ProFTPD": ["CVE-2020-9273"],
            "vsftpd": ["CVE-2011-2523"],
            "MySQL": ["CVE-2021-27928"],
            "PostgreSQL": ["CVE-2021-23214"],
            "Redis": ["CVE-2022-24834"]
        }
        
        for service, cves in cve_map.items():
            if service.lower() in product.lower():
                return cves
        
        return []
    
    def _get_remediation(self, port: Optional[int], protocol: str, severity: str) -> str:
        """Generate remediation suggestions"""
        if port in [21, 22, 23, 25, 110, 143]:
            return f"Consider restricting access to port {port} ({protocol}) to trusted IPs only."
        
        if protocol == "ftp" and severity in ["high", "critical"]:
            return "FTP service detected. Consider using SFTP or FTPS instead."
        
        if protocol == "telnet":
            return "Telnet transmits credentials in plaintext. Use SSH instead."
        
        if protocol == "smb":
            return "SMBv1 should be disabled. Ensure latest patches are applied."
        
        return "Review service configuration and apply security best practices."
    
    def _get_exploit_references(self, cves: List[str], product: Optional[str]) -> List[str]:
        """Get exploit database references"""
        references = []
        
        for cve in cves:
            references.append(f"https://nvd.nist.gov/vuln/detail/{cve}")
            references.append(f"https://exploit-db.com/search?cve={cve}")
        
        if product:
            references.append(f"https://www.rapid7.com/db/?q={product}")
            references.append(f"https://sploitus.com/?search={product}")
        
        return references
    
    async def stealth_scan(self, target: str, decoy_hosts: List[str] = None) -> Dict[str, Any]:
        """Perform stealth scan with decoy hosts"""
        cmd = [self.config["path"], "-sS", "-D", "RND:10"]
        
        if decoy_hosts:
            decoys = ",".join(decoy_hosts[:5])  # Max 5 decoys
            cmd = [self.config["path"], "-sS", "-D", decoys]
        
        cmd.extend(["-T2", "-f", "--data-length", "200", target])
        
        result = await asyncio.to_thread(self.execute_shell, cmd, timeout=1800)
        return result
    
    async def vulnerability_scan(self, target: str) -> Dict[str, Any]:
        """Run vulnerability detection scripts"""
        vuln_scripts = [
            "http-vuln-*",
            "smb-vuln-*",
            "ftp-vuln-*",
            "sshv1-vuln-*",
            "ssl-*"
        ]
        
        return await self.scan(
            target=target,
            scan_type="tcp_syn",
            scripts=vuln_scripts,
            output_format="xml"
        )
