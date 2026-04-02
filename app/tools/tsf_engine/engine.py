import asyncio
import subprocess
import json
from typing import Dict, List, Any, Optional
from datetime import datetime
import tempfile
from pathlib import Path
import logging
from app.sdk.base import ToolWrapper
from .sctp_client import SCTPClient
from .carver import TSFCarver

class TSFEngine(ToolWrapper):
    """Telecom Security & Forensic Engine for SS7/SIP analysis"""
    
    def __init__(self):
        super().__init__("tsf_engine", {
            "sctp_port": 2905,
            "ss7_test_mode": os.getenv("SCTP_TEST_MODE", "true").lower() == "true",
            "max_pcap_size": int(os.getenv("MAX_PCAP_SIZE_MB", 1024)) * 1024 * 1024,
            "audio_processing": {
                "sample_rate": 8000,
                "channels": 1,
                "bit_depth": 16
            }
        })
        self.sctp_client = SCTPClient()
        self.carver = TSFCarver()
        self.audio_queue = asyncio.Queue()
        
    async def analyze_pcap(self, pcap_path: str, 
                          extract_audio: bool = True,
                          analyze_signaling: bool = True) -> Dict[str, Any]:
        """
        Analyze telecom PCAP file for signaling and media
        
        Args:
            pcap_path: Path to PCAP file
            extract_audio: Whether to extract RTP audio
            analyze_signaling: Whether to analyze SS7/SIP signaling
        
        Returns:
            Analysis results with findings
        """
        results = {
            "pcap_file": pcap_path,
            "analysis_time": datetime.utcnow().isoformat(),
            "signaling_analysis": {},
            "audio_extraction": {},
            "security_findings": []
        }
        
        try:
            # Check file size
            pcap_size = Path(pcap_path).stat().st_size
            if pcap_size > self.config["max_pcap_size"]:
                return {"error": f"PCAP file too large: {pcap_size} bytes", "status": "failed"}
            
            # Analyze signaling protocols
            if analyze_signaling:
                signaling_results = await self._analyze_signaling_protocols(pcap_path)
                results["signaling_analysis"] = signaling_results
                
                # Generate security findings from signaling
                findings = self._generate_signaling_findings(signaling_results)
                results["security_findings"].extend(findings)
            
            # Extract and process audio
            if extract_audio:
                audio_results = await self._extract_and_process_audio(pcap_path)
                results["audio_extraction"] = audio_results
                
                # Generate findings from audio analysis
                audio_findings = self._generate_audio_findings(audio_results)
                results["security_findings"].extend(audio_findings)
                
                # Trigger AI pipeline for audio processing
                if audio_results.get("wav_files"):
                    await self._trigger_audio_pipeline(audio_results["wav_files"])
            
            return results
            
        except Exception as e:
            self.logger.error(f"PCAP analysis failed: {e}")
            return {"error": str(e), "status": "failed"}
    
    async def _analyze_signaling_protocols(self, pcap_path: str) -> Dict[str, Any]:
        """Analyze SS7, SIP, Diameter protocols"""
        analysis = {
            "ss7": {},
            "sip": {},
            "diameter": {},
            "messages": []
        }
        
        # Analyze SS7 messages
        if self._has_protocol(pcap_path, "gsm_map"):
            ss7_results = await self._analyze_ss7(pcap_path)
            analysis["ss7"] = ss7_results
        
        # Analyze SIP messages
        if self._has_protocol(pcap_path, "sip"):
            sip_results = await self._analyze_sip(pcap_path)
            analysis["sip"] = sip_results
        
        # Analyze Diameter messages
        if self._has_protocol(pcap_path, "diameter"):
            diameter_results = await self._analyze_diameter(pcap_path)
            analysis["diameter"] = diameter_results
        
        return analysis
    
    def _has_protocol(self, pcap_path: str, protocol: str) -> bool:
        """Check if PCAP contains specific protocol"""
        try:
            cmd = ["tshark", "-r", pcap_path, "-Y", protocol, "-c", "1"]
            result = subprocess.run(cmd, capture_output=True, text=True)
            return result.returncode == 0 and result.stdout.strip() != ""
        except:
            return False
    
    async def _analyze_ss7(self, pcap_path: str) -> Dict[str, Any]:
        """Analyze SS7/MAP messages"""
        results = {
            "messages": [],
            "vulnerabilities": [],
            "anomalies": []
        }
        
        try:
            # Extract SS7 messages
            cmd = [
                "tshark", "-r", pcap_path,
                "-Y", "gsm_map",
                "-T", "fields",
                "-e", "gsm_map.opcode",
                "-e", "gsm_map.imsi",
                "-e", "gsm_map.msisdn",
                "-e", "frame.time"
            ]
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            if stdout:
                lines = stdout.decode().strip().split('\n')
                for line in lines:
                    if line.strip():
                        parts = line.split('\t')
                        if len(parts) >= 3:
                            message = {
                                "opcode": parts[0],
                                "imsi": parts[1] if len(parts) > 1 else "",
                                "msisdn": parts[2] if len(parts) > 2 else "",
                                "timestamp": parts[3] if len(parts) > 3 else ""
                            }
                            results["messages"].append(message)
                            
                            # Check for suspicious patterns
                            if self._is_suspicious_ss7_message(message):
                                results["anomalies"].append({
                                    "type": "suspicious_ss7",
                                    "message": message,
                                    "severity": "high"
                                })
            
            # Check for known SS7 vulnerabilities
            vulnerabilities = self._check_ss7_vulnerabilities(pcap_path)
            results["vulnerabilities"] = vulnerabilities
            
        except Exception as e:
            self.logger.error(f"SS7 analysis failed: {e}")
        
        return results
    
    def _is_suspicious_ss7_message(self, message: Dict) -> bool:
        """Detect suspicious SS7 messages"""
        suspicious_opcodes = [
            "sendRoutingInfo",  # SRI - can be used for tracking
            "provideSubscriberInfo",  # PSI - can leak location
            "insertSubscriberData",  # Could be used for fraud
            "deleteSubscriberData"   # Could be used for DoS
        ]
        
        if message.get("opcode") in suspicious_opcodes:
            return True
        
        # Check for unusual frequency
        # (In real implementation, would track message rates)
        
        return False
    
    def _check_ss7_vulnerabilities(self, pcap_path: str) -> List[Dict]:
        """Check for known SS7 vulnerabilities"""
        vulnerabilities = []
        
        # Check for unencrypted MAP messages
        cmd = [
            "tshark", "-r", pcap_path,
            "-Y", "gsm_map && !gsm_map.security_header",
            "-c", "10"
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.stdout.strip():
            vulnerabilities.append({
                "type": "unencrypted_map",
                "description": "Unencrypted MAP messages detected",
                "severity": "critical",
                "count": len(result.stdout.strip().split('\n'))
            })
        
        # Check for location tracking attempts
        cmd = [
            "tshark", "-r", pcap_path,
            "-Y", "gsm_map.opcode == provideSubscriberInfo",
            "-c", "10"
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.stdout.strip():
            vulnerabilities.append({
                "type": "location_tracking",
                "description": "Location tracking messages detected",
                "severity": "high",
                "count": len(result.stdout.strip().split('\n'))
            })
        
        return vulnerabilities
    
    async def _analyze_sip(self, pcap_path: str) -> Dict[str, Any]:
        """Analyze SIP messages for security issues"""
        results = {
            "calls": [],
            "registration_attempts": [],
            "security_issues": []
        }
        
        try:
            # Extract SIP calls
            cmd = [
                "tshark", "-r", pcap_path,
                "-Y", "sip",
                "-T", "fields",
                "-e", "sip.Call-ID",
                "-e", "sip.from",
                "-e", "sip.to",
                "-e", "sip.Request-Line",
                "-e", "sip.Status-Code"
            ]
            
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            stdout, stderr = await process.communicate()
            
            calls = {}
            if stdout:
                lines = stdout.decode().strip().split('\n')
                for line in lines:
                    if line.strip():
                        parts = line.split('\t')
                        if len(parts) >= 2:
                            call_id = parts[0]
                            if call_id not in calls:
                                calls[call_id] = {
                                    "call_id": call_id,
                                    "from": parts[1] if len(parts) > 1 else "",
                                    "to": parts[2] if len(parts) > 2 else "",
                                    "requests": [],
                                    "responses": []
                                }
                            
                            if parts[3]:  # Request-Line
                                calls[call_id]["requests"].append(parts[3])
                            if parts[4]:  # Status-Code
                                calls[call_id]["responses"].append(parts[4])
            
            results["calls"] = list(calls.values())
            
            # Check for SIP security issues
            security_issues = self._check_sip_security(pcap_path)
            results["security_issues"] = security_issues
            
        except Exception as e:
            self.logger.error(f"SIP analysis failed: {e}")
        
        return results
    
    def _check_sip_security(self, pcap_path: str) -> List[Dict]:
        """Check for SIP security vulnerabilities"""
        issues = []
        
        # Check for SIP authentication bypass
        cmd = [
            "tshark", "-r", pcap_path,
            "-Y", "sip && sip.Authorization == \"\" && sip.Request-Line contains \"INVITE\"",
            "-c", "10"
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.stdout.strip():
            issues.append({
                "type": "auth_bypass",
                "description": "SIP INVITE without authentication",
                "severity": "critical",
                "count": len(result.stdout.strip().split('\n'))
            })
        
        # Check for SIP flooding
        cmd = [
            "tshark", "-r", pcap_path,
            "-z", "io,stat,1,COUNT(sip) sip",
            "-q"
        ]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        if "COUNT(sip)" in result.stdout:
            # Parse rate (simplified)
            lines = result.stdout.split('\n')
            for line in lines:
                if "COUNT(sip)" in line:
                    try:
                        count = int(line.split('|')[-2])
                        if count > 100:  # More than 100 SIP messages per second
                            issues.append({
                                "type": "flood_attack",
                                "description": f"High SIP message rate: {count}/sec",
                                "severity": "high",
                                "rate": count
                            })
                    except:
                        pass
        
        return issues
    
    async def _extract_and_process_audio(self, pcap_path: str) -> Dict[str, Any]:
        """Extract RTP audio from PCAP"""
        results = {
            "streams": [],
            "wav_files": [],
            "encrypted_files": [],
            "metadata": {}
        }
        
        try:
            # Use carver to extract RTP streams
            carver_results = self.carver.extract_rtp_from_pcap(pcap_path)
            
            if "streams" in carver_results:
                for stream in carver_results["streams"]:
                    results["streams"].append({
                        "ssrc": stream.get("ssrc"),
                        "src_ip": stream.get("src_ip"),
                        "dst_ip": stream.get("dst_ip"),
                        "packet_count": stream.get("packet_count", 0),
                        "wav_file": stream.get("wav_file"),
                        "encrypted_file": stream.get("encrypted_file")
                    })
                    
                    if stream.get("wav_file"):
                        results["wav_files"].append(stream["wav_file"])
                    
                    if stream.get("encrypted_file"):
                        results["encrypted_files"].append(stream["encrypted_file"])
            
            results["metadata"] = carver_results.get("metadata", {})
            
        except Exception as e:
            self.logger.error(f"Audio extraction failed: {e}")
        
        return results
    
    def _generate_signaling_findings(self, signaling_results: Dict) -> List[Dict]:
        """Generate security findings from signaling analysis"""
        findings = []
        
        # SS7 findings
        for vuln in signaling_results.get("ss7", {}).get("vulnerabilities", []):
            findings.append({
                "id": f"tsf-ss7-{vuln['type']}",
                "timestamp": datetime.utcnow().isoformat(),
                "tool": "tsf_engine",
                "severity": vuln.get("severity", "medium"),
                "category": "telecom",
                "title": f"SS7 Vulnerability: {vuln['type']}",
                "description": vuln.get("description", ""),
                "target": "SS7 Network",
                "port": 2905,
                "protocol": "sctp",
                "evidence": vuln,
                "cve": ["CVE-2016-10076"],  # Example CVE
                "cvss": 8.1,
                "remediation": "Implement SS7 firewall with MAP message filtering",
                "references": [
                    "https://www.ptsecurity.com/ww-en/analytics/ss7-guide/",
                    "https://media.ccc.de/v/34c3-8940-ss7_hold_still_we_re_going_to_track_you"
                ],
                "raw_data": signaling_results.get("ss7", {})
            })
        
        # SIP findings
        for issue in signaling_results.get("sip", {}).get("security_issues", []):
            findings.append({
                "id": f"tsf-sip-{issue['type']}",
                "timestamp": datetime.utcnow().isoformat(),
                "tool": "tsf_engine",
                "severity": issue.get("severity", "medium"),
                "category": "voip",
                "title": f"SIP Security Issue: {issue['type']}",
                "description": issue.get("description", ""),
                "target": "SIP Server",
                "port": 5060,
                "protocol": "sip",
                "evidence": issue,
                "cve": None,
                "cvss": 7.5,
                "remediation": "Implement SIP authentication and rate limiting",
                "references": [
                    "https://tools.ietf.org/html/rfc3261",
                    "https://www.voip-info.org/sip-security/"
                ],
                "raw_data": signaling_results.get("sip", {})
            })
        
        return findings
    
    def _generate_audio_findings(self, audio_results: Dict) -> List[Dict]:
        """Generate findings from audio analysis"""
        findings = []
        
        for stream in audio_results.get("streams", []):
            if stream.get("packet_count", 0) > 1000:  # Large call
                findings.append({
                    "id": f"tsf-audio-{stream.get('ssrc', 'unknown')}",
                    "timestamp": datetime.utcnow().isoformat(),
                    "tool": "tsf_engine",
                    "severity": "medium",
                    "category": "telecom",
                    "title": f"Large Audio Stream: {stream.get('src_ip')} -> {stream.get('dst_ip')}",
                    "description": f"Large audio stream detected ({stream.get('packet_count')} packets)",
                    "target": stream.get("dst_ip", ""),
                    "port": None,
                    "protocol": "rtp",
                    "evidence": stream,
                    "cve": None,
                    "cvss": 5.0,
                    "remediation": "Monitor for unusual call patterns",
                    "references": [],
                    "raw_data": stream
                })
        
        return findings
    
    async def _trigger_audio_pipeline(self, wav_files: List[str]):
        """Trigger audio intelligence pipeline"""
        for wav_file in wav_files:
            await self.audio_queue.put({
                "file_path": wav_file,
                "analysis_type": "full",  # speech_to_text, speaker_diarization, emotion_detection
                "priority": "normal"
            })
    
    async def test_ss7_security(self, target_ip: str, test_type: str = "sri") -> Dict[str, Any]:
        """
        Test SS7 network security by sending test messages
        
        Args:
            target_ip: SS7 gateway IP
            test_type: Type of test (sri, psi, etc.)
        
        Returns:
            Test results with security assessment
        """
        if self.config["ss7_test_mode"]:
            self.logger.warning("Running in test mode - not sending real SS7 messages")
        
        results = {
            "target": target_ip,
            "test_type": test_type,
            "timestamp": datetime.utcnow().isoformat(),
            "vulnerabilities_found": [],
            "security_assessment": "unknown"
        }
        
        try:
            if test_type == "sri":
                # Send Routing Information test
                test_result = await self.sctp_client.send_sri_test(
                    target_ip,
                    self.config["sctp_port"],
                    test_mode=self.config["ss7_test_mode"]
                )
                results.update(test_result)
                
                if test_result.get("response_received"):
                    if test_result.get("location_leaked"):
                        results["vulnerabilities_found"].append({
                            "type": "location_leakage",
                            "description": "Subscriber location information leaked via SRI",
                            "severity": "critical"
                        })
                        results["security_assessment"] = "vulnerable"
                    else:
                        results["security_assessment"] = "secure"
            
            elif test_type == "psi":
                # Provide Subscriber Information test
                test_result = await self.sctp_client.send_psi_test(
                    target_ip,
                    self.config["sctp_port"],
                    test_mode=self.config["ss7_test_mode"]
                )
                results.update(test_result)
                
                if test_result.get("response_received"):
                    if test_result.get("subscriber_data_leaked"):
                        results["vulnerabilities_found"].append({
                            "type": "subscriber_data_leak",
                            "description": "Subscriber data leaked via PSI",
                            "severity": "high"
                        })
                        results["security_assessment"] = "vulnerable"
                    else:
                        results["security_assessment"] = "secure"
            
            elif test_type == "interception":
                # Call interception test
                test_result = await self.sctp_client.test_interception(
                    target_ip,
                    self.config["sctp_port"],
                    test_mode=self.config["ss7_test_mode"]
                )
                results.update(test_result)
                
                if test_result.get("interception_possible"):
                    results["vulnerabilities_found"].append({
                        "type": "call_interception",
                        "description": "Call interception possible via SS7",
                        "severity": "critical"
                    })
                    results["security_assessment"] = "vulnerable"
                else:
                    results["security_assessment"] = "secure"
        
        except Exception as e:
            self.logger.error(f"SS7 security test failed: {e}")
            results["error"] = str(e)
            results["security_assessment"] = "test_failed"
        
        return results
