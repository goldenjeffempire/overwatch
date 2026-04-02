import pyshark
import asyncio
from typing import Dict, List, Any, Optional
from datetime import datetime
from collections import defaultdict
from app.sdk.base import ToolWrapper

class NetworkAnalyzer(ToolWrapper):
    """Network traffic analysis and anomaly detection"""
    
    def __init__(self):
        super().__init__("network_analyzer", {
            "capture_interface": os.getenv("CAPTURE_INTERFACE", "eth0"),
            "capture_filter": os.getenv("CAPTURE_FILTER", ""),
            "analysis_duration_seconds": int(os.getenv("ANALYSIS_DURATION", 300)),
            "anomaly_thresholds": {
                "dns_query_rate": 100,  # queries per minute per host
                "http_request_rate": 500,  # requests per minute per host
                "connection_rate": 1000,  # connections per minute per host
                "data_transfer_rate_mbps": 100  # MB per second per host
            }
        })
        
    async def capture_and_analyze(self, duration: Optional[int] = None) -> Dict[str, Any]:
        """
        Capture and analyze network traffic
        
        Args:
            duration: Capture duration in seconds
        
        Returns:
            Analysis results with findings
        """
        duration = duration or self.config["analysis_duration_seconds"]
        
        try:
            # Start capture
            capture_filter = self.config["capture_filter"]
            
            cap = pyshark.LiveCapture(
                interface=self.config["capture_interface"],
                display_filter=capture_filter,
                use_json=True,
                include_raw=True
            )
            
            packets = []
            
            # Capture packets for specified duration
            start_time = datetime.now()
            
            for packet in cap.sniff_continuously(packet_count=10000):
                packets.append(packet)
                
                elapsed_time = (datetime.now() - start_time).total_seconds()
                if elapsed_time >= duration and len(packets) >= 100:
                    break
            
            cap.close()
            
            # Analyze captured packets
            analysis_results = await self._analyze_packets(packets)
            
            return {
                **analysis_results,
                "capture_duration_seconds": elapsed_time,
                "packets_captured": len(packets),
                "timestamp": start_time.isoformat(),
                "interface": self.config["capture_interface"]
            }
            
        except Exception as e:
            self.logger.error(f"Network capture failed: {e}")
            return {"error": str(e), "status": "failed"}
    
    async def analyze_pcap(self, pcap_file: str) -> Dict[str, Any]:
        """Analyze existing PCAP file"""
        try:
            cap = pyshark.FileCapture(
                pcap_file,
                use_json=True,
                include_raw=True
            )
            
            packets = list(cap)
            cap.close()
            
            analysis_results = await self._analyze_packets(packets)
            
            return {
                **analysis_results,
                "pcap_file": pcap_file,
                "packets_analyzed": len(packets),
                "timestamp": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            self.logger.error(f"PCAP analysis failed: {e}")
            return {"error": str(e), "status": "failed"}
    
    async def _analyze_packets(self, packets: List) -> Dict[str, Any]:
        """Analyze captured packets for anomalies"""
        findings = []
        statistics = {
            "protocols": defaultdict(int),
            "source_ips": defaultdict(int),
            "dest_ips": defaultdict(int),
            "top_talkers": defaultdict(int),
            "dns_queries": defaultdict(int),
            "http_requests": defaultdict(int),
            "connections": defaultdict(set)
        }
        
        try:
            for packet in packets:
                # Protocol statistics
                if hasattr(packet, 'highest_layer'):
                    statistics["protocols"][packet.highest_layer] += 1
                
                # Source and destination IPs
                if hasattr(packet, 'ip'):
                    statistics["source_ips"][packet.ip.src] += 1
                    statistics["dest_ips"][packet.ip.dst] += 1
                    
                    # Top talkers (bytes transferred)
                    if hasattr(packet, 'length'):
                        statistics["top_talkers"][packet.ip.src] += int(packet.length)
                
                # DNS analysis
                if hasattr(packet, 'dns'):
                    if hasattr(packet.dns, 'qry_name'):
                        statistics["dns_queries"][packet.dns.qry_name] += 1
                        
                        # Check for suspicious DNS queries
                        suspicious_dns = await self._check_suspicious_dns(packet.dns.qry_name)
                        if suspicious_dns:
                            findings.append(suspicious_dns)
                
                # HTTP analysis
                if hasattr(packet, 'http'):
                    if hasattr(packet.http, 'request_uri'):
                        statistics["http_requests"][packet.http.request_uri] += 1
                        
                        # Check for suspicious HTTP requests
                        suspicious_http = await self._check_suspicious_http(packet.http)
                        if suspicious_http:
                            findings.append(suspicious_http)
                
                # Connection tracking
                if hasattr(packet, 'ip') and hasattr(packet, 'tcp'):
                    connection_key = f"{packet.ip.src}:{packet.tcp.srcport}-{packet.ip.dst}:{packet.tcp.dstport}"
                    statistics["connections"][packet.ip.src].add(connection_key)
            
            # Check for anomalies
            anomalies = await self._detect_anomalies(statistics)
            findings.extend(anomalies)
            
            # Calculate statistics
            total_packets = len(packets)
            total_bytes = sum(int(packet.length) for packet in packets if hasattr(packet, 'length'))
            
            # Top protocols
            top_protocols = sorted(statistics["protocols"].items(), 
                                  key=lambda x: x[1], reverse=True)[:10]
            
            # Top talkers
            top_talkers = sorted(statistics["top_talkers"].items(),
                                key=lambda x: x[1], reverse=True)[:10]
            
            # Top DNS queries
            top_dns = sorted(statistics["dns_queries"].items(),
                            key=lambda x: x[1], reverse=True)[:10]
            
            return {
                "statistics": {
                    "total_packets": total_packets,
                    "total_bytes": total_bytes,
                    "bytes_per_second": total_bytes / 60 if total_packets > 0 else 0,
                    "packets_per_second": total_packets / 60,
                    "top_protocols": dict(top_protocols),
                    "top_talkers": dict(top_talkers),
                    "top_dns_queries": dict(top_dns),
                    "unique_ips": len(statistics["source_ips"]),
                    "unique_connections": sum(len(conns) for conns in statistics["connections"].values())
                },
                "findings_count": len(findings),
                "findings": findings,
                "anomalies_detected": len(anomalies)
            }
            
        except Exception as e:
            self.logger.error(f"Packet analysis failed: {e}")
            return {"statistics": {}, "findings": [], "anomalies_detected": 0}
    
    async def _check_suspicious_dns(self, query_name: str) -> Optional[Dict]:
        """Check DNS query for suspicious patterns"""
        suspicious_patterns = [
            (r"\.onion$", "Tor hidden service domain"),
            (r"\.xyz$", "Suspicious TLD .xyz"),
            (r"\.top$", "Suspicious TLD .top"),
            (r"\.win$", "Suspicious TLD .win"),
            (r"\.biz$", "Suspicious TLD .biz"),
            (r"\.tk$", "Free domain .tk"),
            (r"\.ml$", "Free domain .ml"),
            (r"\.ga$", "Free domain .ga"),
            (r"\.cf$", "Free domain .cf"),
            (r"\.gq$", "Free domain .gq"),
            (r"command-and-control", "C&C domain pattern"),
            (r"malware", "Malware domain pattern"),
            (r"exploit", "Exploit domain pattern"),
            (r"\.dyn$", "Dynamic DNS domain"),
            (r"\.ddns$", "Dynamic DNS domain"),
            (r"\.no-ip$", "Dynamic DNS domain"),
        ]
        
        import re
        for pattern, description in suspicious_patterns:
            if re.search(pattern, query_name, re.IGNORECASE):
                return {
                    "id": f"dns-suspicious-{hash(query_name)}",
                    "severity": "medium",
                    "title": f"Suspicious DNS Query: {query_name}",
                    "description": f"DNS query matches suspicious pattern: {description}",
                    "category": "network_anomaly",
                    "evidence": {
                        "query": query_name,
                        "pattern": pattern,
                        "description": description
                    }
                }
        
        return None
    
    async def _check_suspicious_http(self, http_layer) -> Optional[Dict]:
        """Check HTTP request for suspicious patterns"""
        suspicious_patterns = [
            (r"/etc/passwd", "LFI attempt"),
            (r"\.\./", "Path traversal attempt"),
            (r"<script>", "XSS attempt"),
            (r"union.*select", "SQL injection attempt"),
            (r"exec.*\(.*\)", "Command injection attempt"),
            (r"\.php\?.*=.*\.\./", "PHP file inclusion"),
            (r"\.\.%2f", "URL encoded path traversal"),
            (r"\.\.%5c", "URL encoded path traversal"),
            (r"\.\.%255c", "Double URL encoded path traversal"),
        ]
        
        import re
        if hasattr(http_layer, 'request_uri'):
            request_uri = http_layer.request_uri
            
            for pattern, description in suspicious_patterns:
                if re.search(pattern, request_uri, re.IGNORECASE):
                    return {
                        "id": f"http-suspicious-{hash(request_uri)}",
                        "severity": "high",
                        "title": f"Suspicious HTTP Request: {request_uri}",
                        "description": f"HTTP request matches attack pattern: {description}",
                        "category": "network_anomaly",
                        "evidence": {
                            "uri": request_uri,
                            "pattern": pattern,
                            "description": description
                        }
                    }
        
        return None
    
    async def _detect_anomalies(self, statistics: Dict) -> List[Dict]:
        """Detect network anomalies from statistics"""
        anomalies = []
        thresholds = self.config["anomaly_thresholds"]
        
        # Check DNS query rate anomalies
        for domain, count in statistics["dns_queries"].items():
            if count > thresholds["dns_query_rate"]:
                anomalies.append({
                    "id": f"anomaly-dns-rate-{hash(domain)}",
                    "severity": "medium",
                    "title": f"High DNS Query Rate: {domain}",
                    "description": f"Domain {domain} has {count} queries (threshold: {thresholds['dns_query_rate']})",
                    "category": "rate_anomaly",
                    "evidence": {
                        "domain": domain,
                        "query_count": count,
                        "threshold": thresholds["dns_query_rate"]
                    }
                })
        
        # Check connection rate anomalies
        for ip, connections in statistics["connections"].items():
            connection_count = len(connections)
            if connection_count > thresholds["connection_rate"]:
                anomalies.append({
                    "id": f"anomaly-connection-rate-{hash(ip)}",
                    "severity": "high",
                    "title": f"High Connection Rate: {ip}",
                    "description": f"IP {ip} has {connection_count} connections (threshold: {thresholds['connection_rate']})",
                    "category": "rate_anomaly",
                    "evidence": {
                        "ip": ip,
                        "connection_count": connection_count,
                        "threshold": thresholds["connection_rate"]
                    }
                })
        
        # Check data transfer anomalies
        for ip, bytes_transferred in statistics["top_talkers"].items():
            mbps = bytes_transferred / (1024 * 1024) / 60  # Convert to MB per second
            if mbps > thresholds["data_transfer_rate_mbps"]:
                anomalies.append({
                    "id": f"anomaly-data-rate-{hash(ip)}",
                    "severity": "high",
                    "title": f"High Data Transfer Rate: {ip}",
                    "description": f"IP {ip} transferred {mbps:.2f} MB/s (threshold: {thresholds['data_transfer_rate_mbps']} MB/s)",
                    "category": "rate_anomaly",
                    "evidence": {
                        "ip": ip,
                        "data_rate_mbps": mbps,
                        "threshold": thresholds["data_transfer_rate_mbps"]
                    }
                })
        
        # Check for port scanning patterns
        if len(statistics["connections"]) > 0:
            avg_connections_per_ip = sum(len(conns) for conns in statistics["connections"].values()) / len(statistics["connections"])
            
            if avg_connections_per_ip > 50:  # Arbitrary threshold for port scanning
                anomalies.append({
                    "id": "anomaly-port-scanning",
                    "severity": "high",
                    "title": "Possible Port Scanning Activity",
                    "description": f"Average connections per IP: {avg_connections_per_ip:.2f}",
                    "category": "scanning_anomaly",
                    "evidence": {
                        "avg_connections_per_ip": avg_connections_per_ip,
                        "threshold": 50,
                        "total_unique_ips": len(statistics["connections"])
                    }
                })
        
        return anomalies
    
    async def real_time_monitor(self, duration: int = 300) -> Dict[str, Any]:
        """Real-time network monitoring with anomaly detection"""
        try:
            anomalies = []
            alerts = []
            
            # Start capture with callback
            cap = pyshark.LiveCapture(
                interface=self.config["capture_interface"],
                display_filter=self.config["capture_filter"],
                use_json=True
            )
            
            start_time = datetime.now()
            
            def packet_callback(packet):
                nonlocal anomalies, alerts
                
                # Check packet for immediate threats
                threat = self._check_immediate_threat(packet)
                if threat:
                    alerts.append({
                        **threat,
                        "timestamp": datetime.now().isoformat(),
                        "packet_summary": str(packet)
                    })
                
                # Check for DDoS patterns
                if hasattr(packet, 'ip'):
                    ddos_check = self._check_ddos_pattern(packet)
                    if ddos_check:
                        anomalies.append(ddos_check)
            
            # Apply callback
            cap.apply_on_packets(packet_callback, timeout=duration)
            cap.close()
            
            return {
                "monitoring_duration_seconds": duration,
                "alerts_generated": len(alerts),
                "anomalies_detected": len(anomalies),
                "alerts": alerts[:10],  # Limit to 10 most recent
                "anomalies": anomalies[:10],
                "start_time": start_time.isoformat(),
                "end_time": datetime.now().isoformat()
            }
            
        except Exception as e:
            self.logger.error(f"Real-time monitoring failed: {e}")
            return {"error": str(e), "status": "failed"}
    
    def _check_immediate_threat(self, packet) -> Optional[Dict]:
        """Check packet for immediate threats"""
        # Check for known attack signatures
        if hasattr(packet, 'tcp'):
            # SYN flood detection
            if hasattr(packet.tcp, 'flags_syn') and packet.tcp.flags_syn == '1':
                if hasattr(packet.tcp, 'flags_ack') and packet.tcp.flags_ack == '0':
                    return {
                        "type": "syn_flood",
                        "severity": "high",
                        "description": "SYN flood packet detected",
                        "source": getattr(packet, 'ip.src', 'unknown'),
                        "destination": getattr(packet, 'ip.dst', 'unknown'),
                        "source_port": packet.tcp.srcport,
                        "destination_port": packet.tcp.dstport
                    }
        
        # Check for malformed packets
        if hasattr(packet, 'malformed'):
            return {
                "type": "malformed_packet",
                "severity": "medium",
                "description": "Malformed packet detected",
                "source": getattr(packet, 'ip.src', 'unknown'),
                "destination": getattr(packet, 'ip.dst', 'unknown')
            }
        
        return None
    
    def _check_ddos_pattern(self, packet) -> Optional[Dict]:
        """Check for DDoS attack patterns"""
        # This is a simplified example - real DDoS detection would be more complex
        return None

    async def analyze_pcap(self, pcap_file: str) -> Dict[str, Any]:
        """Analyze existing PCAP file"""
        try:
            cap = pyshark.FileCapture(
                pcap_file,
                use_json=True,
                include_raw=True
            )
            
            packets = list(cap)
            cap.close()
            
            analysis_results = await self._analyze_packets(packets)
            
            return {
                **analysis_results,
                "pcap_file": pcap_file,
                "packets_analyzed": len(packets),
                "timestamp": datetime.utcnow().isoformat()
            }
            
        except Exception as e:
            self.logger.error(f"PCAP analysis failed: {e}")
            return {"error": str(e), "status": "failed"}
    
    async def _analyze_packets(self, packets: List) -> Dict[str, Any]:
        """Analyze packet collection for anomalies"""
        findings = []
        statistics = {
            "protocols": defaultdict(int),
            "source_ips": defaultdict(int),
            "dest_ips": defaultdict(int),
            "ports": defaultdict(int),
            "bytes_transferred": 0
        }
        
        try:
            # First pass: Collect statistics
            for packet in packets:
                # Protocol statistics
                if hasattr(packet, 'highest_layer'):
                    statistics["protocols"][packet.highest_layer] += 1
                
                # IP statistics
                if hasattr(packet, 'ip'):
                    statistics["source_ips"][packet.ip.src] += 1
                    statistics["dest_ips"][packet.ip.dst] += 1
                
                # Port statistics
                if hasattr(packet, 'tcp'):
                    statistics["ports"][packet.tcp.srcport] += 1
                    statistics["ports"][packet.tcp.dstport] += 1
                elif hasattr(packet, 'udp'):
                    statistics["ports"][packet.udp.srcport] += 1
                    statistics["ports"][packet.udp.dstport] += 1
                
                # Size statistics
                if hasattr(packet, 'length'):
                    statistics["bytes_transferred"] += int(packet.length)
            
            # Second pass: Detect anomalies
            findings.extend(await self._detect_dos_attacks(packets, statistics))
            findings.extend(await self._detect_port_scans(packets, statistics))
            findings.extend(await self._detect_data_exfiltration(packets, statistics))
            findings.extend(await self._detect_suspicious_protocols(packets, statistics))
            findings.extend(await self._detect_dns_anomalies(packets, statistics))
            findings.extend(await self._detect_http_anomalies(packets, statistics))
            
            # Calculate metrics
            total_packets = len(packets)
            unique_protocols = len(statistics["protocols"])
            unique_ips = len(set(list(statistics["source_ips"].keys()) + 
                                 list(statistics["dest_ips"].keys())))
            
            return {
                "statistics": {
                    "total_packets": total_packets,
                    "bytes_transferred": statistics["bytes_transferred"],
                    "unique_protocols": unique_protocols,
                    "unique_ips": unique_ips,
                    "top_protocols": dict(sorted(statistics["protocols"].items(), 
                                                key=lambda x: x[1], reverse=True)[:10]),
                    "top_source_ips": dict(sorted(statistics["source_ips"].items(), 
                                                 key=lambda x: x[1], reverse=True)[:10]),
                    "top_dest_ips": dict(sorted(statistics["dest_ips"].items(), 
                                               key=lambda x: x[1], reverse=True)[:10]),
                    "top_ports": dict(sorted(statistics["ports"].items(), 
                                            key=lambda x: x[1], reverse=True)[:10])
                },
                "findings": findings,
                "findings_count": len(findings),
                "anomalies_detected": len([f for f in findings if f.get("severity") in ["high", "critical"]])
            }
            
        except Exception as e:
            self.logger.error(f"Packet analysis failed: {e}")
            return {"statistics": {}, "findings": [], "findings_count": 0, "anomalies_detected": 0}
    
    async def _detect_dos_attacks(self, packets: List, statistics: Dict) -> List[Dict]:
        """Detect Denial of Service attacks"""
        findings = []
        thresholds = self.config["anomaly_thresholds"]
        
        # Check connection rate per source IP
        for source_ip, packet_count in statistics["source_ips"].items():
            # Calculate packets per minute (assuming 5-minute capture)
            packets_per_minute = (packet_count / 5) * 60
            
            if packets_per_minute > thresholds["connection_rate"]:
                findings.append({
                    "type": "dos_connection_flood",
                    "severity": "critical",
                    "title": f"High connection rate from {source_ip}",
                    "description": f"Source IP {source_ip} sending {packets_per_minute:.0f} packets/minute",
                    "remediation": "Implement rate limiting, block source IP",
                    "evidence": {
                        "source_ip": source_ip,
                        "packets_per_minute": packets_per_minute,
                        "threshold": thresholds["connection_rate"]
                    }
                })
        
        # Check SYN flood (many SYN packets without corresponding SYN-ACK)
        syn_packets = defaultdict(int)
        syn_ack_packets = defaultdict(int)
        
        for packet in packets:
            if hasattr(packet, 'tcp'):
                src_ip = packet.ip.src if hasattr(packet, 'ip') else "unknown"
                
                if packet.tcp.flags_syn == '1' and packet.tcp.flags_ack == '0':
                    syn_packets[src_ip] += 1
                elif packet.tcp.flags_syn == '1' and packet.tcp.flags_ack == '1':
                    syn_ack_packets[src_ip] += 1
        
        for src_ip, syn_count in syn_packets.items():
            syn_ack_count = syn_ack_packets.get(src_ip, 0)
            ratio = syn_count / (syn_ack_count + 1)  # Avoid division by zero
            
            if syn_count > 100 and ratio > 10:  # Many SYNs, few SYN-ACKs
                findings.append({
                    "type": "syn_flood",
                    "severity": "critical",
                    "title": f"SYN flood from {src_ip}",
                    "description": f"Possible SYN flood: {syn_count} SYN packets, only {syn_ack_count} SYN-ACK responses",
                    "remediation": "Enable SYN cookies, implement DDoS protection",
                    "evidence": {
                        "source_ip": src_ip,
                        "syn_count": syn_count,
                        "syn_ack_count": syn_ack_count,
                        "ratio": ratio
                    }
                })
        
        return findings
    
    async def _detect_port_scans(self, packets: List, statistics: Dict) -> List[Dict]:
        """Detect port scanning activity"""
        findings = []
        
        # Track unique ports per source IP
        source_ports = defaultdict(set)
        
        for packet in packets:
            if hasattr(packet, 'tcp') and hasattr(packet, 'ip'):
                src_ip = packet.ip.src
                dst_port = packet.tcp.dstport
                source_ports[src_ip].add(dst_port)
            elif hasattr(packet, 'udp') and hasattr(packet, 'ip'):
                src_ip = packet.ip.src
                dst_port = packet.udp.dstport
                source_ports[src_ip].add(dst_port)
        
        # Detect horizontal port scans (many ports on single host)
        for src_ip, ports in source_ports.items():
            unique_ports = len(ports)
            
            if unique_ports > 50:  # Scanning many ports
                findings.append({
                    "type": "port_scan_horizontal",
                    "severity": "high",
                    "title": f"Port scan from {src_ip}",
                    "description": f"Source IP {src_ip} scanned {unique_ports} unique ports",
                    "remediation": "Block scanning IP, implement port scan detection",
                    "evidence": {
                        "source_ip": src_ip,
                        "unique_ports_scanned": unique_ports,
                        "ports": sorted(list(ports))[:20]  # First 20 ports
                    }
                })
        
        # Detect vertical port scans (single port on many hosts)
        dest_port_counts = defaultdict(set)
        
        for packet in packets:
            if hasattr(packet, 'tcp') and hasattr(packet, 'ip'):
                dst_port = packet.tcp.dstport
                dst_ip = packet.ip.dst
                dest_port_counts[dst_port].add(dst_ip)
            elif hasattr(packet, 'udp') and hasattr(packet, 'ip'):
                dst_port = packet.udp.dstport
                dst_ip = packet.ip.dst
                dest_port_counts[dst_port].add(dst_ip)
        
        for port, hosts in dest_port_counts.items():
            unique_hosts = len(hosts)
            
            if unique_hosts > 20:  # Many hosts, same port
                findings.append({
                    "type": "port_scan_vertical",
                    "severity": "medium",
                    "title": f"Network sweep on port {port}",
                    "description": f"Port {port} targeted on {unique_hosts} unique hosts",
                    "remediation": "Investigate scanning source, block if malicious",
                    "evidence": {
                        "port": port,
                        "unique_hosts_targeted": unique_hosts,
                        "hosts": sorted(list(hosts))[:10]  # First 10 hosts
                    }
                })
        
        return findings
    
    async def _detect_data_exfiltration(self, packets: List, statistics: Dict) -> List[Dict]:
        """Detect potential data exfiltration"""
        findings = []
        thresholds = self.config["anomaly_thresholds"]
        
        # Calculate data transfer per source IP
        ip_data = defaultdict(int)
        
        for packet in packets:
            if hasattr(packet, 'ip') and hasattr(packet, 'length'):
                src_ip = packet.ip.src
                ip_data[src_ip] += int(packet.length)
        
        # Check for large data transfers
        for src_ip, bytes_transferred in ip_data.items():
            megabytes = bytes_transferred / (1024 * 1024)
            
            # Calculate MB per second (assuming 5-minute capture)
            mbps = (megabytes / 300)  # 300 seconds = 5 minutes
            
            if mbps > thresholds["data_transfer_rate_mbps"]:
                findings.append({
                    "type": "data_exfiltration",
                    "severity": "high",
                    "title": f"High data transfer from {src_ip}",
                    "description": f"Source IP {src_ip} transferred {megabytes:.2f} MB ({mbps:.2f} MB/s)",
                    "remediation": "Investigate data transfer, check for unauthorized exfiltration",
                    "evidence": {
                        "source_ip": src_ip,
                        "megabytes_transferred": megabytes,
                        "mbps": mbps,
                        "threshold": thresholds["data_transfer_rate_mbps"]
                    }
                })
        
        # Check for DNS tunneling (large DNS queries/responses)
        dns_sizes = defaultdict(list)
        
        for packet in packets:
            if hasattr(packet, 'dns') and hasattr(packet, 'length'):
                if hasattr(packet, 'ip'):
                    src_ip = packet.ip.src
                    dns_sizes[src_ip].append(int(packet.length))
        
        for src_ip, sizes in dns_sizes.items():
            if len(sizes) > 10:  # At least 10 DNS packets
                avg_size = sum(sizes) / len(sizes)
                
                if avg_size > 500:  # Average DNS packet > 500 bytes (suspicious)
                    findings.append({
                        "type": "dns_tunneling",
                        "severity": "high",
                        "title": f"Possible DNS tunneling from {src_ip}",
                        "description": f"Large DNS packets from {src_ip} (avg: {avg_size:.0f} bytes)",
                        "remediation": "Monitor DNS traffic, implement DNS filtering",
                        "evidence": {
                            "source_ip": src_ip,
                            "average_packet_size": avg_size,
                            "packet_count": len(sizes)
                        }
                    })
        
        return findings
    
    async def _detect_suspicious_protocols(self, packets: List, statistics: Dict) -> List[Dict]:
        """Detect suspicious protocol usage"""
        findings = []
        
        # Check for known malicious protocols/ports
        suspicious_ports = {
            4444: "Metasploit/Meterpreter",
            31337: "Back Orifice",
            6667: "IRC (often used by bots)",
            6660: "IRC (often used by bots)",
            6661: "IRC (often used by bots)",
            6662: "IRC (often used by bots)",
            6663: "IRC (often used by bots)",
            6664: "IRC (often used by bots)",
            6665: "IRC (often used by bots)",
            6666: "IRC (often used by bots)",
            6668: "IRC (often used by bots)",
            6669: "IRC (often used by bots)",
            8080: "HTTP proxy",
            1080: "SOCKS proxy",
            9050: "TOR proxy",
            9051: "TOR proxy",
            9150: "TOR proxy"
        }
        
        for packet in packets:
            if hasattr(packet, 'tcp') and hasattr(packet, 'ip'):
                dst_port = int(packet.tcp.dstport)
                
                if dst_port in suspicious_ports:
                    findings.append({
                        "type": "suspicious_port",
                        "severity": "medium",
                        "title": f"Suspicious port {dst_port} ({suspicious_ports[dst_port]})",
                        "description": f"Connection to suspicious port {dst_port} from {packet.ip.src} to {packet.ip.dst}",
                        "remediation": "Investigate traffic, block if unauthorized",
                        "evidence": {
                            "source_ip": packet.ip.src,
                            "dest_ip": packet.ip.dst,
                            "port": dst_port,
                            "protocol": suspicious_ports[dst_port]
                        }
                    })
        
        # Check for ICMP tunneling
        icmp_data_sizes = []
        
        for packet in packets:
            if hasattr(packet, 'icmp') and hasattr(packet, 'length'):
                packet_size = int(packet.length)
                icmp_data_sizes.append(packet_size)
        
        if icmp_data_sizes:
            avg_icmp_size = sum(icmp_data_sizes) / len(icmp_data_sizes)
            
            if avg_icmp_size > 100:  # Large ICMP packets
                findings.append({
                    "type": "icmp_tunneling",
                    "severity": "medium",
                    "title": "Possible ICMP tunneling",
                    "description": f"Large ICMP packets detected (avg: {avg_icmp_size:.0f} bytes)",
                    "remediation": "Monitor ICMP traffic, implement size limits",
                    "evidence": {
                        "average_packet_size": avg_icmp_size,
                        "packet_count": len(icmp_data_sizes)
                    }
                })
        
        return findings
    
    async def _detect_dns_anomalies(self, packets: List, statistics: Dict) -> List[Dict]:
        """Detect DNS anomalies"""
        findings = []
        thresholds = self.config["anomaly_thresholds"]
        
        # Count DNS queries per source IP
        dns_queries = defaultdict(int)
        dns_domains = defaultdict(set)
        
        for packet in packets:
            if hasattr(packet, 'dns') and hasattr(packet, 'ip'):
                src_ip = packet.ip.src
                
                # Count queries
                if hasattr(packet.dns, 'qry_name'):
                    dns_queries[src_ip] += 1
                    dns_domains[src_ip].add(packet.dns.qry_name)
        
        # Check for DNS query floods
        for src_ip, query_count in dns_queries.items():
            queries_per_minute = (query_count / 5) * 60  # Assuming 5-minute capture
            
            if queries_per_minute > thresholds["dns_query_rate"]:
                findings.append({
                    "type": "dns_flood",
                    "severity": "high",
                    "title": f"DNS query flood from {src_ip}",
                    "description": f"Source IP {src_ip} sending {queries_per_minute:.0f} DNS queries/minute",
                    "remediation": "Implement DNS rate limiting, check for malware",
                    "evidence": {
                        "source_ip": src_ip,
                        "queries_per_minute": queries_per_minute,
                        "unique_domains": len(dns_domains[src_ip]),
                        "threshold": thresholds["dns_query_rate"]
                    }
                })
        
        # Check for DGA (Domain Generation Algorithm) patterns
        for src_ip, domains in dns_domains.items():
            if len(domains) > 20:  # Many unique domains
                # Analyze domain names for DGA patterns
                suspicious_domains = []
                
                for domain in domains:
                    # Check for random-looking domains (common in DGA)
                    if len(domain) > 30:  # Very long domain
                        suspicious_domains.append(domain)
                    elif domain.count('.') > 3:  # Many subdomains
                        suspicious_domains.append(domain)
                    elif any(char.isdigit() for char in domain.split('.')[0]):  # Numbers in domain
                        # This could be normal, so lower severity
                        pass
                
                if suspicious_domains:
                    findings.append({
                        "type": "dga_detection",
                        "severity": "medium",
                        "title": f"Possible DGA activity from {src_ip}",
                        "description": f"Source IP {src_ip} querying {len(suspicious_domains)} suspicious domains",
                        "remediation": "Investigate for malware, block suspicious domains",
                        "evidence": {
                            "source_ip": src_ip,
                            "suspicious_domain_count": len(suspicious_domains),
                            "suspicious_domains": suspicious_domains[:10]  # First 10
                        }
                    })
        
        return findings
    
    async def _detect_http_anomalies(self, packets: List, statistics: Dict) -> List[Dict]:
        """Detect HTTP anomalies"""
        findings = []
        thresholds = self.config["anomaly_thresholds"]
        
        # Count HTTP requests per source IP
        http_requests = defaultdict(int)
        http_methods = defaultdict(Counter)
        http_user_agents = defaultdict(set)
        
        for packet in packets:
            if hasattr(packet, 'http') and hasattr(packet, 'ip'):
                src_ip = packet.ip.src
                http_requests[src_ip] += 1
                
                # Track HTTP methods
                if hasattr(packet.http, 'request_method'):
                    http_methods[src_ip][packet.http.request_method] += 1
                
                # Track User-Agents
                if hasattr(packet.http, 'user_agent'):
                    http_user_agents[src_ip].add(packet.http.user_agent)
        
        # Check for HTTP floods
        for src_ip, request_count in http_requests.items():
            requests_per_minute = (request_count / 5) * 60  # Assuming 5-minute capture
            
            if requests_per_minute > thresholds["http_request_rate"]:
                findings.append({
                    "type": "http_flood",
                    "severity": "high",
                    "title": f"HTTP request flood from {src_ip}",
                    "description": f"Source IP {src_ip} sending {requests_per_minute:.0f} HTTP requests/minute",
                    "remediation": "Implement WAF, rate limiting, block IP if malicious",
                    "evidence": {
                        "source_ip": src_ip,
                        "requests_per_minute": requests_per_minute,
                        "threshold": thresholds["http_request_rate"],
                        "methods": dict(http_methods[src_ip])
                    }
                })
        
        # Check for suspicious User-Agents
        suspicious_agents = [
            "sqlmap", "nikto", "nmap", "w3af", "metasploit",
            "havij", "acunetix", "appscan", "burpsuite",
            "zap", "wpscan", "joomscan", "sql injection",
            "xss", "scanner", "hack", "exploit"
        ]
        
        for src_ip, agents in http_user_agents.items():
            for agent in agents:
                agent_lower = agent.lower()
                for suspicious in suspicious_agents:
                    if suspicious in agent_lower:
                        findings.append({
                            "type": "suspicious_user_agent",
                            "severity": "medium",
                            "title": f"Suspicious HTTP User-Agent from {src_ip}",
                            "description": f"Source IP {src_ip} using suspicious User-Agent: {agent}",
                            "remediation": "Block scanning tools, implement WAF rules",
                            "evidence": {
                                "source_ip": src_ip,
                                "user_agent": agent,
                                "matched_pattern": suspicious
                            }
                        })
                        break
        
        # Check for POST floods (potential brute force)
        for src_ip, methods in http_methods.items():
            post_count = methods.get("POST", 0)
            get_count = methods.get("GET", 0)
            
            if post_count > 100 and post_count > (get_count * 10):  # Excessive POSTs
                findings.append({
                    "type": "http_post_flood",
                    "severity": "medium",
                    "title": f"HTTP POST flood from {src_ip}",
                    "description": f"Source IP {src_ip} sending {post_count} POST requests (potential brute force)",
                    "remediation": "Implement CAPTCHA, rate limiting for POST requests",
                    "evidence": {
                        "source_ip": src_ip,
                        "post_count": post_count,
                        "get_count": get_count
                    }
                })
        
        return findings
    
    async def realtime_monitoring(self, callback=None):
        """Start real-time network monitoring"""
        try:
            cap = pyshark.LiveCapture(
                interface=self.config["capture_interface"],
                display_filter=self.config["capture_filter"]
            )
            
            self.logger.info(f"Starting real-time monitoring on {self.config['capture_interface']}")
            
            for packet in cap.sniff_continuously():
                # Quick analysis of each packet
                packet_analysis = await self._analyze_packet(packet)
                
                if packet_analysis and callback:
                    # Call callback with analysis results
                    await callback(packet_analysis)
                
                # Check for stop condition
                if self._should_stop_monitoring():
                    break
            
            cap.close()
            
        except Exception as e:
            self.logger.error(f"Realtime monitoring failed: {e}")
    
    async def _analyze_packet(self, packet) -> Dict[str, Any]:
        """Quick analysis of single packet"""
        analysis = {}
        
        try:
            # Basic packet info
            if hasattr(packet, 'highest_layer'):
                analysis['protocol'] = packet.highest_layer
            
            if hasattr(packet, 'ip'):
                analysis['source_ip'] = packet.ip.src
                analysis['dest_ip'] = packet.ip.dst
            
            if hasattr(packet, 'tcp'):
                analysis['source_port'] = packet.tcp.srcport
                analysis['dest_port'] = packet.tcp.dstport
                analysis['flags'] = self._get_tcp_flags(packet.tcp)
            
            elif hasattr(packet, 'udp'):
                analysis['source_port'] = packet.udp.srcport
                analysis['dest_port'] = packet.udp.dstport
            
            # Size
            if hasattr(packet, 'length'):
                analysis['size'] = int(packet.length)
            
            # Timestamp
            analysis['timestamp'] = packet.sniff_time.isoformat()
            
            # Quick threat assessment
            analysis['threat_level'] = self._assess_packet_threat(packet, analysis)
            
        except Exception as e:
            self.logger.debug(f"Packet analysis failed: {e}")
        
        return analysis
    
    def _get_tcp_flags(self, tcp_layer) -> str:
        """Extract TCP flags as string"""
        flags = []
        
        if tcp_layer.flags_syn == '1':
            flags.append('SYN')
        if tcp_layer.flags_ack == '1':
            flags.append('ACK')
        if tcp_layer.flags_fin == '1':
            flags.append('FIN')
        if tcp_layer.flags_rst == '1':
            flags.append('RST')
        if tcp_layer.flags_psh == '1':
            flags.append('PSH')
        if tcp_layer.flags_urg == '1':
            flags.append('URG')
        
        return '-'.join(flags) if flags else 'NONE'
    
    def _assess_packet_threat(self, packet, analysis: Dict) -> str:
        """Assess threat level of single packet"""
        # Check for suspicious ports
        suspicious_ports = {4444, 31337, 6660, 6661, 6662, 6663, 6664, 
                           6665, 6666, 6667, 6668, 6669, 8080, 1080, 
                           9050, 9051, 9150}
        
        if 'dest_port' in analysis:
            dest_port = int(analysis['dest_port'])
            if dest_port in suspicious_ports:
                return "high"
        
        # Check for SYN packets to non-standard ports
        if analysis.get('flags') == 'SYN' and 'dest_port' in analysis:
            dest_port = int(analysis['dest_port'])
            if dest_port > 1024 and dest_port not in {80, 443, 22, 21, 25, 110, 143}:
                return "medium"
        
        # Check for large DNS packets
        if analysis.get('protocol') == 'DNS' and analysis.get('size', 0) > 500:
            return "medium"
        
        return "low"
    
    def _should_stop_monitoring(self) -> bool:
        """Check if monitoring should stop"""
        # Implement stop conditions (e.g., signal, time limit, etc.)
        return False
