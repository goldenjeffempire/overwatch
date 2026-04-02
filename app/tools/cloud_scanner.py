import subprocess
import json
from typing import Dict, List, Any, Optional
from app.sdk.base import ToolWrapper, FindingParser

class CloudScanner(ToolWrapper):
    """Cloud security scanner for AWS, Azure, GCP"""
    
    def __init__(self):
        super().__init__("cloud_scanner", {
            "aws_cli_path": "/usr/local/bin/aws",
            "azure_cli_path": "/usr/bin/az",
            "gcloud_path": "/usr/bin/gcloud",
            "scan_categories": ["iam", "network", "storage", "compute", "database"]
        })
    
    async def scan_aws(self, profile: str = "default") -> Dict[str, Any]:
        """Scan AWS account for security issues"""
        findings = []
        
        # Scan IAM policies
        iam_findings = await self._scan_aws_iam(profile)
        findings.extend(iam_findings)
        
        # Scan S3 buckets
        s3_findings = await self._scan_aws_s3(profile)
        findings.extend(s3_findings)
        
        # Scan EC2 instances
        ec2_findings = await self._scan_aws_ec2(profile)
        findings.extend(ec2_findings)
        
        # Scan VPC configurations
        vpc_findings = await self._scan_aws_vpc(profile)
        findings.extend(vpc_findings)
        
        return {
            "cloud_provider": "aws",
            "profile": profile,
            "findings_count": len(findings),
            "findings": findings,
            "timestamp": self._get_timestamp()
        }
    
    async def _scan_aws_iam(self, profile: str) -> List[Dict]:
        """Scan AWS IAM for security issues"""
        findings = []
        
        try:
            # Get IAM users
            cmd = [self.config["aws_cli_path"], "--profile", profile, 
                   "iam", "list-users", "--output", "json"]
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                users_data = json.loads(result["stdout"])
                
                for user in users_data.get("Users", []):
                    # Check for unused credentials
                    cmd = [self.config["aws_cli_path"], "--profile", profile,
                           "iam", "get-user", "--user-name", user["UserName"],
                           "--output", "json"]
                    
                    user_result = await self.execute_shell(cmd)
                    
                    if user_result.get("stdout"):
                        user_details = json.loads(user_result["stdout"])
                        
                        # Check password last used
                        password_last_used = user_details.get("User", {}).get("PasswordLastUsed")
                        if not password_last_used:
                            findings.append({
                                "id": f"aws-iam-user-{user['UserName']}",
                                "severity": "medium",
                                "title": f"Inactive IAM User: {user['UserName']}",
                                "description": f"IAM user {user['UserName']} has never used password",
                                "remediation": "Review and remove unused IAM users",
                                "category": "iam",
                                "evidence": user_details
                            })
            
            # Get IAM policies
            cmd = [self.config["aws_cli_path"], "--profile", profile,
                   "iam", "list-policies", "--output", "json"]
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                policies_data = json.loads(result["stdout"])
                
                for policy in policies_data.get("Policies", []):
                    # Check for overly permissive policies
                    if policy["Arn"].endswith("/AdministratorAccess"):
                        findings.append({
                            "id": f"aws-iam-policy-{policy['PolicyName']}",
                            "severity": "critical",
                            "title": f"Administrator Access Policy: {policy['PolicyName']}",
                            "description": f"Policy {policy['PolicyName']} grants administrator access",
                            "remediation": "Review and restrict administrator access",
                            "category": "iam",
                            "evidence": policy
                        })
        
        except Exception as e:
            self.logger.error(f"AWS IAM scan failed: {e}")
        
        return findings
    
    async def _scan_aws_s3(self, profile: str) -> List[Dict]:
        """Scan AWS S3 buckets for security issues"""
        findings = []
        
        try:
            # List all buckets
            cmd = [self.config["aws_cli_path"], "--profile", profile,
                   "s3api", "list-buckets", "--output", "json"]
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                buckets_data = json.loads(result["stdout"])
                
                for bucket in buckets_data.get("Buckets", []):
                    bucket_name = bucket["Name"]
                    
                    # Check bucket policy
                    cmd = [self.config["aws_cli_path"], "--profile", profile,
                           "s3api", "get-bucket-policy", "--bucket", bucket_name,
                           "--output", "json"]
                    
                    policy_result = await self.execute_shell(cmd)
                    
                    if policy_result.get("stdout"):
                        policy_data = json.loads(policy_result["stdout"])
                        
                        # Check for public access
                        policy_json = json.loads(policy_data["Policy"])
                        statements = policy_json.get("Statement", [])
                        
                        for statement in statements:
                            if statement.get("Principal", {}).get("AWS") == "*":
                                findings.append({
                                    "id": f"aws-s3-bucket-{bucket_name}",
                                    "severity": "critical",
                                    "title": f"Public S3 Bucket: {bucket_name}",
                                    "description": f"S3 bucket {bucket_name} has public access policy",
                                    "remediation": "Restrict bucket access to specific principals",
                                    "category": "storage",
                                    "evidence": policy_json
                                })
                    
                    # Check bucket ACL
                    cmd = [self.config["aws_cli_path"], "--profile", profile,
                           "s3api", "get-bucket-acl", "--bucket", bucket_name,
                           "--output", "json"]
                    
                    acl_result = await self.execute_shell(cmd)
                    
                    if acl_result.get("stdout"):
                        acl_data = json.loads(acl_result["stdout"])
                        
                        for grant in acl_data.get("Grants", []):
                            if grant.get("Grantee", {}).get("Type") == "Group" and \
                               grant.get("Grantee", {}).get("URI") == "http://acs.amazonaws.com/groups/global/AllUsers":
                                findings.append({
                                    "id": f"aws-s3-acl-{bucket_name}",
                                    "severity": "critical",
                                    "title": f"Public S3 ACL: {bucket_name}",
                                    "description": f"S3 bucket {bucket_name} has public ACL",
                                    "remediation": "Remove public ACL grants",
                                    "category": "storage",
                                    "evidence": acl_data
                                })
        
        except Exception as e:
            self.logger.error(f"AWS S3 scan failed: {e}")
        
        return findings
    
    async def scan_azure(self, subscription_id: Optional[str] = None) -> Dict[str, Any]:
        """Scan Azure subscription for security issues"""
        findings = []
        
        try:
            # Get subscription info
            cmd = [self.config["azure_cli_path"], "account", "show",
                   "--output", "json"]
            
            if subscription_id:
                cmd.extend(["--subscription", subscription_id])
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                subscription_data = json.loads(result["stdout"])
                
                # Scan resources in subscription
                cmd = [self.config["azure_cli_path"], "resource", "list",
                       "--subscription", subscription_data["id"],
                       "--output", "json"]
                
                resources_result = await self.execute_shell(cmd)
                
                if resources_result.get("stdout"):
                    resources_data = json.loads(resources_result["stdout"])
                    
                    for resource in resources_data:
                        # Check for public network access
                        if resource.get("type") in ["Microsoft.Compute/virtualMachines",
                                                    "Microsoft.Web/sites",
                                                    "Microsoft.Sql/servers"]:
                            findings.append({
                                "id": f"azure-resource-{resource['id']}",
                                "severity": "medium",
                                "title": f"Azure Resource: {resource['name']}",
                                "description": f"Resource {resource['name']} of type {resource['type']}",
                                "category": "compute",
                                "evidence": resource
                            })
        
        except Exception as e:
            self.logger.error(f"Azure scan failed: {e}")
        
        return {
            "cloud_provider": "azure",
            "subscription_id": subscription_id,

    async def scan_azure(self, subscription_id: Optional[str] = None) -> Dict[str, Any]:
        """Scan Azure subscription for security issues"""
        findings = []
        
        try:
            # Get subscription info
            cmd = [self.config["azure_cli_path"], "account", "show",
                   "--output", "json"]
            
            if subscription_id:
                cmd.extend(["--subscription", subscription_id])
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                subscription_data = json.loads(result["stdout"])
                
                # Scan resources in subscription
                cmd = [self.config["azure_cli_path"], "resource", "list",
                       "--subscription", subscription_data["id"],
                       "--output", "json"]
                
                resources_result = await self.execute_shell(cmd)
                
                if resources_result.get("stdout"):
                    resources_data = json.loads(resources_result["stdout"])
                    
                    for resource in resources_data:
                        # Check for public network access
                        if resource.get("type") in ["Microsoft.Compute/virtualMachines",
                                                    "Microsoft.Web/sites",
                                                    "Microsoft.Sql/servers"]:
                            findings.append({
                                "id": f"azure-resource-{resource['id']}",
                                "severity": "medium",
                                "title": f"Azure Resource: {resource['name']}",
                                "description": f"Resource {resource['name']} of type {resource['type']}",
                                "category": "compute",
                                "evidence": resource
                            })
        
        except Exception as e:
            self.logger.error(f"Azure scan failed: {e}")
        
        return {
            "cloud_provider": "azure",
            "subscription_id": subscription_id,
            "findings_count": len(findings),
            "findings": findings,
            "timestamp": self._get_timestamp()
        }
    
    async def scan_gcp(self, project_id: Optional[str] = None) -> Dict[str, Any]:
        """Scan GCP project for security issues"""
        findings = []
        
        try:
            # Get project info
            cmd = [self.config["gcloud_path"], "config", "list",
                   "--format", "json"]
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                config_data = json.loads(result["stdout"])
                project_id = project_id or config_data.get("core", {}).get("project")
                
                if project_id:
                    # List compute instances
                    cmd = [self.config["gcloud_path"], "compute", "instances", "list",
                           "--project", project_id, "--format", "json"]
                    
                    instances_result = await self.execute_shell(cmd)
                    
                    if instances_result.get("stdout"):
                        instances_data = json.loads(instances_result["stdout"])
                        
                        for instance in instances_data:
                            # Check for external IPs
                            for network_interface in instance.get("networkInterfaces", []):
                                for access_config in network_interface.get("accessConfigs", []):
                                    if access_config.get("natIP"):
                                        findings.append({
                                            "id": f"gcp-instance-{instance['name']}",
                                            "severity": "medium",
                                            "title": f"GCP Instance with External IP: {instance['name']}",
                                            "description": f"Compute instance {instance['name']} has external IP {access_config['natIP']}",
                                            "remediation": "Review firewall rules and consider using internal IP only",
                                            "category": "compute",
                                            "evidence": instance
                                        })
                    
                    # List storage buckets
                    cmd = [self.config["gcloud_path"], "storage", "buckets", "list",
                           "--project", project_id, "--format", "json"]
                    
                    buckets_result = await self.execute_shell(cmd)
                    
                    if buckets_result.get("stdout"):
                        buckets_data = json.loads(buckets_result["stdout"])
                        
                        for bucket in buckets_data:
                            # Check bucket permissions
                            cmd = [self.config["gcloud_path"], "storage", "buckets", "get-iam-policy",
                                   f"._get_file_info(file_path)
            results.update(file_info)
            
            # Perform requested analyses
            indicators = []
            
            if "static" in analysis_types:
                static_indicators = await self._static_analysis(file_path)
                indicators.extend(static_indicators)
            
            if "yara" in analysis_types and self.yara_rules:
                yara_indicators = await self._yara_analysis(file_path)
                indicators.extend(yara_indicators)
            
            if "clamav" in analysis_types:
                clamav_indicators = await self._clamav_analysis(file_path)
                indicators.extend(clamav_indicators)
            
            if "pe" in analysis_types and file_path.lower().endswith(('.exe', '.dll')):
                pe_indicators = await self._pe_analysis(file_path)
                indicators.extend(pe_indicators)
            
            # Calculate threat score
            score = self._calculate_threat_score(indicators)
            results["score"] = score
            
            # Determine verdict
            if score >= 80:
                results["verdict"] = "malicious"
            elif score >= 50:
                results["verdict"] = "suspicious"
            elif score >= 20:
                results["verdict"] = "suspicious_low"
            else:
                results["verdict"] = "clean"
            
            results["indicators"] = indicators
            
            # If suspicious or malicious, quarantine file
            if results["verdict"] in ["malicious", "suspicious"]:
                await self._quarantine_file(file_path, results)
        
        except Exception as e:
            self.logger.error(f"Malware analysis failed: {e}")
            return {"error": str(e), "status": "failed"}
        
        return results
    
    async def _get_file_info(self, file_path: str) -> Dict[str, Any]:
        """Get basic file information"""
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            
            # Calculate hashes
            md5_hash = hashlib.md5(content).hexdigest()
            sha1_hash = hashlib.sha1(content).hexdigest()
            sha256_hash = hashlib.sha256(content).hexdigest()
            
            # Get file type
            file_type = magic.from_file(file_path)
            
            # Get file size
            file_size = len(content)
            
            return {
                "md5": md5_hash,
                "sha1": sha1_hash,
                "sha256": sha256_hash,
                "file_type": file_type,
                "file_size_bytes": file_size,
                "file_size_human": self._human_readable_size(file_size)
            }
        
        except Exception as e:
            self.logger.error(f"File info extraction failed: {e}")
            return {}
    
    async def _static_analysis(self, file_path: str) -> List[Dict]:
        """Perform static analysis on file"""
        indicators = []
        
        try:
            with open(file_path, 'rb') as f:
                content = f.read()
            
            # Check for suspicious strings
            suspicious_strings = [
                b"http://",
                b"https://",
                b".onion",
                b"powershell",
                b"cmd.exe",
                b"/bin/bash",
                b"/bin/sh",
                b"CreateRemoteThread",
                b"VirtualAllocEx",
                b"WriteProcessMemory",
                b"reg add",
                b"net user",
                b"net localgroup"
            ]
            
            for string in suspicious_strings:
                if string in content.lower():
                    indicators.append({
                        "type": "suspicious_string",
                        "severity": "medium",
                        "description": f"Suspicious string found: {string.decode('utf-8', errors='ignore')}",
                        "evidence": string.decode('utf-8', errors='ignore')
                    })
            
            # Check for embedded executables
            pe_signature = b"MZ"
            elf_signature = b"\x7fELF"
            
            if pe_signature in content or elf_signature in content:
                indicators.append({
                    "type": "embedded_executable",
                    "severity": "high",
                    "description": "Embedded executable detected in file",
                    "evidence": f"PE/ELF signature found at position {content.find(pe_signature)}"
                })
            
            # Check entropy (high entropy may indicate encryption/packing)
            entropy = self._calculate_entropy(content)
            if entropy > 7.5:  # High entropy threshold
                indicators.append({
                    "type": "high_entropy",
                    "severity": "medium",
                    "description": f"High entropy detected ({entropy:.2f}) - possible encryption or packing",
                    "evidence": f"Entropy: {entropy:.2f}"
                })
        
        except Exception as e:
            self.logger.error(f"Static analysis failed: {e}")
        
        return indicators
    
    async def _yara_analysis(self, file_path: str) -> List[Dict]:
        """Analyze file with YARA rules"""
        indicators = []
        
        if not self.yara_rules:
            return indicators
        
        try:
            matches = self.yara_rules.match(file_path)
            
            for match in matches:
                indicators.append({
                    "type": "yara_match",
                    "severity": self._get_yara_severity(match.rule),
                    "description": f"YARA rule match: {match.rule}",
                    "evidence": {
                        "rule": match.rule,
                        "tags": match.tags,
                        "meta": match.meta,
                        "strings": [str(s) for s in match.strings]
                    }
                })
        
        except Exception as e:
            self.logger.error(f"YARA analysis failed: {e}")
        
        return indicators
    
    async def _clamav_analysis(self, file_path: str) -> List[Dict]:
        """Analyze file with ClamAV"""
        indicators = []
        
        try:
            # Use clamdscan if available
            cmd = ["clamdscan", "--fdpass", file_path]
            
            result "clamav_detection",
                            "severity": "critical",
                            "description": f"ClamAV detection: {virus_name}",
                            "evidence": line.strip()
                        })
        
        except Exception as e:
            self.logger.error(f"ClamAV analysis failed: {e}")
        
        return indicators
    
    async def _pe_analysis(self, file_path: str) -> List[Dict]:
        """Analyze PE (Portable Executable) files"""
        indicators = []
        
        try:
            pe = pefile.PE(file_path)
            
            # Check suspicious sections
            suspicious_sections = [".text", ".data", ".rsrc", ".reloc"]
            
            for section in pe.sections:
                section_name = section.Name.decode().strip('\x00')
                
                # Check section characteristics
                if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                    if section_name not in [".text"]:
                        indicators.append({
                            "type": "executable_section",
                            "severity": "high",
                            "description": f"Executable section found: {section_name}",
                            "evidence": f"Section {section_name} has execute permission"
                        })
                
                # Check for packed sections
                if section_name == ".UPX0" or section_name == ".UPX1":
                    indicators.append({
                        "type": "packed_executable",
                        "severity": "high",
                        "description": f"UPX packed section: {section_name}",
                        "evidence": f"Section {section_name} indicates UPX packing"
                    })
            
            # Check imports
            suspicious_imports = [
                ("kernel32.dll", ["CreateRemoteThread", "WriteProcessMemory", 
                                  "VirtualAllocEx", "LoadLibraryA"]),
                ("advapi32.dll", ["RegSetValueExA", "AdjustTokenPrivileges"]),
                ("ws2_32.dll", ["socket", "connect", "send", "recv"]),
                ("wininet.dll", ["InternetOpenA", "InternetConnectA", 
                                 "HttpOpenRequestA", "HttpSendRequestA"])
            ]
            
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode().lower()
                    
                    for suspicious_dll, suspicious_funcs in suspicious_imports:
                        if suspicious_dll in dll_name:
                            for func in entry.imports:
                                func_name = func.name.decode() if func.name else ""
                                
                                if func_name in suspicious_funcs:
                                    indicators.append({
                                        "type": "suspicious_import",
                                        "severity": "medium",
                                        "description": f"Suspicious import: {func_name} from {dll_name}",
                                        "evidence": f"Function {func_name} imported from {dll_name}"
                                    })
        
        except Exception as e:
            self.logger.error(f"PE analysis failed: {e}")
        
        return indicators
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data"""
        import math
        
        if not data:
            return 0.0
        
        entropy = 0.0
        data_len = len(data)
        
        # Count byte frequencies
        frequencies = {}
        for byte in data:
            frequencies[byte] = frequencies.get(byte, 0) + 1
        
        # Calculate entropy
        for count in frequencies.values():
            probability = count / data_len
            entropy -= probability * math.log2(probability)
        
        return entropy
    
    def _get_yara_severity(self, rule_name: str) -> str:
        """Determine severity based on YARA rule name"""
        rule_lower = rule_name.lower()
        
        if any(keyword in rule_lower for keyword in 
               ["malware", "trojan", "ransomware", "backdoor", 
                "rat", "botnet", "exploit", "cve"]):
            return "critical"
        
        elif any(keyword in rule_lower for keyword in 
                 ["suspicious", "packed", "obfuscated", 
                  "dropper", "downloader"]):
            return "high"
        
        elif any(keyword in rule_lower for keyword in 
                 ["adware", "pua", "riskware", 
                  "grayware", "hacktool"]):
            return "medium"
        
        else:
            return "low"
    
    def _calculate_threat_score(self, indicators: List[Dict]) -> int:
        """Calculate threat score based on indicators"""
        score = 0
        
        severity_weights = {
            "critical": 30,
            "high": 20,
            "medium": 10,
            "low": 5
        }
        
        for indicator in indicators:
            severity = indicator.get("severity", "low")
            score += severity_weights.get(severity, 5)
        
        # Cap at 100
        return min(score, 100)
    
    async def _quarantine_file(self, file_path: str, analysis_results: Dict):
        """Move suspicious file to quarantine"""
        try:
            quarantine_dir = Path("/data/quarantine")
            quarantine_dir.mkdir(parents=True, exist_ok=True)
            
            file_name = Path(file_path).name
            quarantine_path = quarantine_dir / f"{analysis_results['sha256']}_{file_name}"
            
            import shutil
            shutil.move(file_path, quarantine_path)
            
            # Log quarantine action
            self.logger.warning(f"File quarantined: {file_path} -> {quarantine_path}")
            
            # Create quarantine record
            record = {
                **analysis_results,
                "original_path": file_path,
                "quarantine_path": str(quarantine_path),
                "quarantine_time": self._get_timestamp(),
                "quarantine_reason": analysis_results["verdict"]
            }
            
            # Store record in database
            await self._store_quarantine_record(record)
        
        except Exception as e:
            self.logger.error(f"Quarantine failed: {e}")
    
    async def _store_quarantine_record(self, record: Dict):
        """Store quarantine record in database"""
        try:
            from sqlalchemy import create_engine, text
            
            db_url = os.getenv("DATABASE_URL")
            if not db_url:
                return
            
            engine = create_engine(db_url)
            
            query = text("""
                INSERT INTO quarantine_records 
                (sha256, file_name, original_path, quarantine_path, 
                 verdict, score, indicators, quarantine_time)
                VALUES (:sha256, :file_name, :original_path, :quarantine_path,
                        :verdict, :score, :indicators, :quarantine_time)
            """)
            
            with engine.connect() as conn:
                conn.execute(query, {
                    "sha256": record.get("sha256"),
                    "file_name": Path(record["original_path"]).name,
                    "original_path": record["original_path"],
                    "quarantine_path": record["quarantine_path"],
                    "verdict": record["verdict"],
                    "score":

    async def scan_azure(self, subscription_id: Optional[str] = None) -> Dict[str, Any]:
        """Scan Azure subscription for security issues"""
        findings = []
        
        try:
            # Get subscription info
            cmd = [self.config["azure_cli_path"], "account", "show",
                   "--output", "json"]
            
            if subscription_id:
                cmd.extend(["--subscription", subscription_id])
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                subscription_data = json.loads(result["stdout"])
                
                # Scan resources in subscription
                cmd = [self.config["azure_cli_path"], "resource", "list",
                       "--subscription", subscription_data["id"],
                       "--output", "json"]
                
                resources_result = await self.execute_shell(cmd)
                
                if resources_result.get("stdout"):
                    resources_data = json.loads(resources_result["stdout"])
                    
                    for resource in resources_data:
                        # Check for public network access
                        if resource.get("type") in ["Microsoft.Compute/virtualMachines",
                                                    "Microsoft.Web/sites",
                                                    "Microsoft.Sql/servers"]:
                            findings.append({
                                "id": f"azure-resource-{resource['id']}",
                                "severity": "medium",
                                "title": f"Azure Resource: {resource['name']}",
                                "description": f"Resource {resource['name']} of type {resource['type']}",
                                "category": "compute",
                                "evidence": resource
                            })
        
        except Exception as e:
            self.logger.error(f"Azure scan failed: {e}")
        
        return {
            "cloud_provider": "azure",
            "subscription_id": subscription_id,
            "findings_count": len(findings),
            "findings": findings,
            "timestamp": self._get_timestamp()
        }
    
    async def scan_gcp(self, project_id: Optional[str] = None) -> Dict[str, Any]:
        """Scan GCP project for security issues"""
        findings = []
        
        try:
            # Get project info
            cmd = [self.config["gcloud_path"], "config", "list",
                   "--format", "json"]
            
            result = await self.execute_shell(cmd)
            
            if result.get("stdout"):
                config_data = json.loads(result["stdout"])
                project_id = project_id or config_data.get("core", {}).get("project")
                
                if project_id:
                    # List compute instances
                    cmd = [self.config["gcloud_path"], "compute", "instances", "list",
                           "--project", project_id, "--format", "json"]
                    
                    instances_result = await self.execute_shell(cmd)
                    
                    if instances_result.get("stdout"):
                        instances_data = json.loads(instances_result["stdout"])
                        
                        for instance in instances_data:
                            # Check for external IPs
                            for network_interface in instance.get("networkInterfaces", []):
                                for access_config in network_interface.get("accessConfigs", []):
                                    if access_config.get("natIP"):
                                        findings.append({
                                            "id": f"gcp-instance-{instance['name']}",
                                            "severity": "medium",
                                            "title": f"GCP Instance with External IP: {instance['name']}",
                                            "description": f"Compute instance {instance['name']} has external IP {access_config['natIP']}",
                                            "remediation": "Review firewall rules and consider using internal IP only",
                                            "category": "compute",
                                            "evidence": instance
                                        })
                    
                    # List storage buckets
                    cmd = [self.config["gcloud_path"], "storage", "buckets", "list",
                           "--project", project_id, "--format", "json"]
                    
                    buckets_result = await self.execute_shell(cmd)
                    
                    if buckets_result.get("stdout"):
                        buckets_data = json.loads(buckets_result["stdout"])
                        
                        for bucket in buckets_data:
                            # Check bucket permissions
                            cmd = [self.config["gcloud_path"], "storage", "buckets", "get-iam-policy",
                                   f"gs://{bucket['id']}", "--format", "json"]
                            
                            iam_result = await self.execute_shell(cmd)
                            
                            if iam_result.get("stdout"):
                                iam_data = json.loads(iam_result["stdout"])
                                
                                for binding in iam_data.get("bindings", []):
                                    if "allUsers" in binding.get("members", []):
                                        findings.append({
                                            "id": f"gcp-bucket-{bucket['id']}",
                                            "severity": "critical",
                                            "title": f"Public GCP Storage Bucket: {bucket['id']}",
                                            "description": f"Storage bucket {bucket['id']} is publicly accessible",
                                            "remediation": "Remove allUsers from bucket IAM policy",
                                            "category": "storage",
                                            "evidence": iam_data
                                        })
        
        except Exception as e:
            self.logger.error(f"GCP scan failed: {e}")
        
        return {
            "cloud_provider": "gcp",
            "project_id": project_id,
            "findings_count": len(findings),
            "findings": findings,
            "timestamp": self._get_timestamp()
        }
    
    async def multi_cloud_scan(self, providers: List[str] = None) -> Dict[str, Any]:
        """Scan multiple cloud providers"""
        if providers is None:
            providers = ["aws", "azure", "gcp"]
        
        results = {}
        total_findings = 0
        
        for provider in providers:
            if provider == "aws":
                provider_results = await self.scan_aws()
            elif provider == "azure":
                provider_results = await self.scan_azure()
            elif provider == "gcp":
                provider_results = await self.scan_gcp()
            else:
                continue
            
            results[provider] = provider_results
            total_findings += provider_results.get("findings_count", 0)
        
        return {
            "scan_type": "multi_cloud",
            "providers_scanned": list(results.keys()),
            "total_findings": total_findings,
            "results": results,
            "timestamp": self._get_timestamp()
        }
