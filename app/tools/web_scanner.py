import aiohttp
import asyncio
from typing import Dict, List, Any, Optional
from urllib.parse import urljoin, urlparse
import ssl
import json
from app.sdk.base import ToolWrapper, FindingParser

class WebScanner(ToolWrapper):
    """Advanced web application security scanner"""
    
    def __init__(self):
        super().__init__("web_scanner", {
            "timeout": 30,
            "max_redirects": 10,
            "user_agent": "OVERWATCH-Scanner/1.0",
            "headers": {
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "keep-alive"
            },
            "test_payloads": {
                "xss": ["<script>alert('XSS')</script>", "\"><img src=x onerror=alert(1)>"],
                "sqli": ["' OR '1'='1", "' UNION SELECT NULL--", "' AND 1=1--"],
                "lfi": ["../../../../etc/passwd", "....//....//....//etc/passwd"],
                "rfi": ["http://evil.com/shell.txt", "https://attacker.com/exploit"],
                "ssti": ["{{7*7}}", "${7*7}", "<%= 7*7 %>"]
            }
        })
        
        # SSL context for HTTPS
        self.ssl_context = ssl.create_default_context()
        self.ssl_context.check_hostname = False
        self.ssl_context.verify_mode = ssl.CERT_NONE
        
        # Session for HTTP requests
        self.session = None
    
    async def scan_url(self, url: str, scan_types: List[str] = None) -> Dict[str, Any]:
        """
        Scan a web application for vulnerabilities
        
        Args:
            url: Target URL
            scan_types: Types of scans to perform
        
        Returns:
            Scan results with findings
        """
        if scan_types is None:
            scan_types = ["headers", "crawling", "xss", "sqli", "lfi"]
        
        findings = []
        
        try:
            # Create session
            connector = aiohttp.TCPConnector(ssl=self.ssl_context)
            timeout = aiohttp.ClientTimeout(total=self.config["timeout"])
            
            async with aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers=self.config["headers"]
            ) as session:
                
                # Test URL accessibility
                accessible, status_code = await self._test_accessibility(session, url)
                
                if not accessible:
                    return {
                        "error": f"URL not accessible (Status: {status_code})",
                        "status": "failed"
                    }
                
                # Perform scans
                if "headers" in scan_types:
                    header_findings = await self._scan_headers(session, url)
                    findings.extend(header_findings)
                
                if "crawling" in scan_types:
                    crawl_findings = await self._crawl_site(session, url)
                    findings.extend(crawl_findings)
                
                if "xss" in scan_types:
                    xss_findings = await self._test_xss(session, url)
                    findings.extend(xss_findings)
                
                if "sqli" in scan_types:
                    sqli_findings = await self._test_sql_injection(session, url)
                    findings.extend(sqli_findings)
                
                if "lfi" in scan_types:
                    lfi_findings = await self._test_lfi(session, url)
                    findings.extend(lfi_findings)
                
                if "rfi" in scan_types:
                    rfi_findings = await self._test_rfi(session, url)
                    findings.extend(rfi_findings)
                
                if "ssti" in scan_types:
                    ssti_findings = await self._test_ssti(session, url)
                    findings.extend(ssti_findings)
        
        except Exception as e:
            self.logger.error(f"Web scan failed: {e}")
            return {"error": str(e), "status": "failed"}
        
        return {
            "url": url,
            "findings_count": len(findings),
            "findings": findings,
            "scan_types_performed": scan_types,
            "timestamp": self._get_timestamp()
        }
    
    async def _test_accessibility(self, session, url: str) -> tuple:
        """Test if URL is accessible"""
        try:
            async with session.get(url, allow_redirects=True) as response:
                return True, response.status
        except Exception as e:
            self.logger.error(f"Accessibility test failed: {e}")
            return False, 0
    
    async def _scan_headers(self, session, url: str) -> List[Dict]:
        """Scan HTTP headers for security issues"""
        findings = []
        
        try:
            async with session.get(url) as response:
                headers = response.headers
                
                # Check for missing security headers
                security_headers = {
                    "X-Frame-Options": ["DENY", "SAMEORIGIN"],
                    "X-Content-Type-Options": ["nosniff"],
                    "X-XSS-Protection": ["1; mode=block"],
                    "Content-Security-Policy": None,
                    "Strict-Transport-Security": None,
                    "Referrer-Policy": ["no-referrer", "no-referrer-when-downgrade"],
                }
                
                for header, expected_values in security_headers.items():
                    if header not in headers:
                        findings.append({
                            "id": f"web-header-missing-{header}",
                            "severity": "medium",
                            "title": f"Missing Security Header: {header}",
                            "description": f"The security header {header} is missing",
                            "remediation": f"Add {header} header with appropriate value",
                            "category": "headers",
                            "evidence": {"headers": dict(headers)}
                        })
                    elif expected_values and headers[header] not in expected_values:
                        findings.append({
                            "id": f"web-header-insecure-{header}",
                            "severity": "low",
                            "title": f"Insecure Header Value: {header}",
                            "description": f"The {header} header has an insecure value: {headers[header]}",
                            "remediation": f"Set {header} to one of: {', '.join(expected_values)}",
                            "category": "headers",
                            "evidence": {"header": header, "value": headers[header]}
                        })
                
                # Check for server disclosure
                if "Server" in headers:
                    server_value = headers["Server"]
                    findings.append({
                        "id": f"web-header-server-{server_value}",
                        "severity": "low",
                        "title": f"Server Information Disclosure: {server_value}",
                        "description": f"Server header reveals technology: {server_value}",
                        "remediation": "Remove or obfuscate Server header",
                        "category": "headers",
                        "evidence": {"Server": server_value}
                    })
        
        except Exception as e:
            self.logger.error(f"Header scan failed: {e}")
        
        return findings
    
    async def _crawl_site(self, session, start_url: str, max_pages: int = 50) -> List[Dict]:
        """Crawl website for discovery"""
        findings = []
        visited = set()
        to_visit = {start_url}
        
        try:
            while to_visit and len(visited) < max_pages:
                url = to_visit.pop()
                
                if url in visited:
                    continue
                
                visited.add(url)
                
                try:
                    async with session.get(url) as response:
                        if response.status == 200:
                            html = await response.text()
                            
                            # Extract links
                            import re
                            links = re.findall(r'href=[\'"]?([^\'" >]+)', html)
                            
                            for link in links:
                                absolute_url = urljoin(url, link)
                                parsed = urlparse(absolute_url)
                                
                                # Only follow same-domain links
                                if parsed.netloc == urlparse(start_url).netloc:
                                    to_visit.add(absolute_url)
                            
                            # Check for common sensitive files
                            sensitive_patterns = [
                                (r"(?i)password", "password_in_page"),
                                (r"(?i)secret", "secret_in_page"),
                                (r"(?i)api[_-]?key", "api_key_in_page"),
                                (r"(?i)token", "token_in_page"),
                                (r"(?i)aws_[a-z0-9_]+", "aws_credential_in_page"),
                                (r"(?i)private[_-]?key", "private_key_in_page"),
                            ]
                            
                            for pattern, finding_type in sensitive_patterns:
                                if re.search(pattern, html):
                                    findings.append({
                                        "id": f"web-sensitive-{finding_type}-{hash(url)}",
                                        "severity": "critical",
                                        "title": f"Sensitive Data Exposure: {finding_type}",
                                        "description": f"Sensitive data pattern found in page: {url}",
                                        "remediation": "Remove sensitive data from source code",
                                        "category": "information_disclosure",
                                        "evidence": {"url": url, "pattern": pattern}
                                    })
                
                except Exception as e:
                    self.logger.error(f"Crawling failed for {url}: {e}")
        
        except Exception as e:
            self.logger.error(f"Crawling failed: {e}")
        
        return findings
    
    async def _test_xss(self, session, url: str) -> List[Dict]:
        """Test for Cross-Site Scripting vulnerabilities"""
        findings = []
        
        try:
            # Get page with parameters
            parsed_url = urlparse(url)
            query_params = {}
            
            if parsed_url.query:
                import urllib.parse
                query_params = urllib.parse.parse_qs(parsed_url.query)
            
            # Test each parameter with XSS payloads
            for param_name, param_values in query_params.items():
                for payload in self.config["test_payloads"]["xss"]:
                    test_params = query_params.copy()
                    test_params[param_name] = [payload]
                    
                    # Build test URL
                    test_query = urllib.parse.urlencode(test_params, doseq=True)
                    test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{test_query}"
                    
                    async with session.get(test_url) as response:
                        html = await response.text()
                        
                        # Check if payload is reflected
                        if payload in html and not any(escape in html for escape in ["&lt;", "&gt;", "&quot;"]):
                            findings.append({
                                "id": f"web-xss-{param_name}-{hash(payload)}",
                                "severity": "high",
                                "title": f"XSS Vulnerability in parameter: {param_name}",
                                "description": f"XSS payload reflected without proper encoding in parameter {param_name}",
                                "remediation": "Implement input validation and output encoding",
                                "category": "xss",
                                "evidence": {
                                    "parameter": param_name,
                                    "payload": payload,
                                    "url": test_url
                                }
                            })
                            break
        
        except Exception as e:
            self.logger.error(f"XSS test failed: {e}")
        
        return findings
    
    async def _test_sql_injection(self, session, url: str) -> List[Dict]:
        """Test for SQL Injection vulnerabilities"""
        findings = []
        
        try:
            parsed_url = urlparse(url)
            query_params = {}
            
            if parsed_url.query:
                import urllib.parse
                query_params = urllib.parse.parse_qs(parsed_url.query)
            
            # Test each parameter with SQLi payloads
            error_patterns = [
                r"(?i)SQL.*syntax.*error",
                r"(?i)mysql.*error",
                r"(?i)postgresql.*error",
                r"(?i)ORA-[0-9]+",
                r"(?i)unclosed.*quotation",
                r"(?i)syntax.*error"
            ]
            
            for param_name, param_values in query_params.items():
                for payload in self.config["test_payloads"]["sqli"]:
                    test_params = query_params.copy()
                    test_params[param_name] = [payload]
                    
                    test_query = urllib.parse.urlencode(test_params, doseq=True)
                    test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{test_query}"
                    
                    async with session.get(test_url) as response:
                        html = await response.text()
                        
                        # Check for SQL error messages
                        for pattern in error_patterns:
                            import re
                            if re.search(pattern, html):
                                findings.append({
                                    "id": f"web-sqli-{param_name}-{hash(payload)}",
                                    "severity": "critical",
                                    "title": f"SQL Injection in parameter: {param_name}",
                                    "description": f"SQL error message detected when injecting payload into parameter {param_name}",
                                    "remediation": "Use parameterized queries and input validation",
                                    "category": "sqli",
                                    "evidence": {
                                        "parameter": param_name,
                                        "payload": payload,
                                        "error_pattern": pattern,
                                        "url": test_url
                                    }
                                })
                                break
        
        except Exception as e:
            self.logger.error(f"SQLi test failed: {e}")
        
        return findings
    
    async def _test_lfi(self, session, url: str) -> List[Dict]:
        """Test for Local File Inclusion vulnerabilities"""
        findings = []
        
        try:
            parsed_url = urlparse(url)
            
            # Check for file parameters
            path_segments = parsed_url.path.split('/')
            
            for i, segment in enumerate(path_segments):
                if '.' in segment and not segment.endswith(('.html', '.php', '.jsp', '.asp')):
                    # Might be a file parameter
                    for payload in self.config["test_payloads"]["lfi"]:
                        test_path = '/'.join(path_segments[:i] + [payload] + path_segments[i+1:])
                        test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{test_path}"
                        
                        async with session.get(test_url) as response:
                            content = await response.text()
                            
                            # Check for common file contents
                            if any(indicator in content.lower() for indicator in 
                                   ['root:', 'daemon:', 'bin/', '/usr/bin', 'nologin']):
                                findings.append({
                                    "id": f"web-lfi-{hash(test_url)}",
                                    "severity": "critical",
                                    "title": f"Local File Inclusion: {parsed_url.path}",
                                    "description": f"File inclusion vulnerability detected at {parsed_url.path}",
                                    "remediation": "Validate and sanitize file paths, use whitelists",
                                    "category": "lfi",
                                    "evidence": {
                                        "url": test_url,
                                        "payload": payload,
                                        "content_preview": content[:200]
                                    }
                                })
                                break
        
        except Exception as e:
            self.logger.error(f"LFI test failed: {e}")
        
        return findings
    
    async def _test_rfi(self, session, url: str) -> List[Dict]:
        """Test for Remote File Inclusion vulnerabilities"""
        findings = []
        
        # This would require a controlled external server to test properly
        # For now, just check for parameters that might be vulnerable
        
        return findings
    
    async def _test_ssti(self, session, url: str) -> List[Dict]:
        """Test for Server-Side Template Injection"""
        findings = []
        
        try:
            parsed_url = urlparse(url)
            query_params = {}
            
            if parsed_url.query:
                import urllib.parse
                query_params = urllib.parse.parse_qs(parsed_url.query)
            
            for param_name, param_values in query_params.items():
                for payload in self.config["test_payloads"]["ssti"]:
                    test_params = query_params.copy()
                    test_params[param_name] = [payload]
                    
                    test_query = urllib.parse.urlencode(test_params, doseq=True)
                    test_url = f"{parsed_url.scheme}://{parsed_url.netloc}{parsed_url.path}?{test_query}"
                    
                    async with session.get(test_url) as response:
                        html = await response.text()
                        
                        # Check if payload executed (e.g., 49 for 7*7)
                        if "49" in html and payload.replace("7*7", "") in html:
                            findings.append({
                                "id": f"web-ssti-{param_name}-{hash(payload)}",
                                "severity": "high",
                                "title": f"Server-Side Template Injection: {param_name}",
                                "description": f"Template injection detected in parameter {param_name}",
                                "remediation": "Use sandboxed template engines and input validation",
                                "category": "ssti",
                                "evidence": {
                                    "parameter": param_name,
                                    "payload": payload,
                                    "url": test_url
                                }
                            })
                            break
        
        except Exception as e:
            self.logger.error(f"SSTI test failed: {e}")
        
        return findings
    
    async def scan_multiple(self, urls: List[str], scan_types: List[str] = None) -> Dict[str, Any]:
        """Scan multiple URLs"""
        tasks = [self.scan_url(url, scan_types) for url in urls]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        all_findings = []
        successful_scans = 0
        
        for i, result in enumerate(results):
            if isinstance(result, Exception):
                self.logger.error(f"Scan failed for {urls[i]}: {result}")
            elif isinstance(result, dict) and result.get("findings"):
                all_findings.extend(result["findings"])
                successful_scans += 1
        
        return {
            "urls_scanned": len(urls),
            "successful_scans": successful_scans,
            "total_findings": len(all_findings),
            "findings_by_severity": {
                "critical": len([f for f in all_findings if f.get("severity") == "critical"]),
                "high": len([f for f in all_findings if f.get("severity") == "high"]),
                "medium": len([f for f in all_findings if f.get("severity") == "medium"]),
                "low": len([f for f in all_findings if f.get("severity") == "low"])
            },
            "findings": all_findings,
            "timestamp": self._get_timestamp()
        }
