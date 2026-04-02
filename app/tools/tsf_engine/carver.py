import subprocess
import tempfile
import os
import logging
from pathlib import Path
from typing import Optional, Dict, Any
import json
from datetime import datetime
from cryptography.fernet import Fernet
import base64

class TSFCarver:
    """RTP to WAV reconstruction with encryption"""
    
    def __init__(self):
        self.logger = logging.getLogger("overwatch.tsf_carver")
        self.temp_dir = tempfile.mkdtemp(prefix="tsf_")
        
        # Initialize encryption
        key = os.getenv('MEDIA_ENCRYPTION_KEY')
        if not key:
            key = Fernet.generate_key()
            os.environ['MEDIA_ENCRYPTION_KEY'] = key.decode()
        self.cipher = Fernet(key.encode() if isinstance(key, str) else key)
    
    def extract_rtp_from_pcap(self, pcap_path: str, output_dir: Optional[str] = None) -> Dict[str, Any]:
        """Extract RTP streams from PCAP using tshark"""
        if not output_dir:
            output_dir = self.temp_dir
        
        results = {
            "streams": [],
            "metadata": {},
            "timestamp": datetime.utcnow().isoformat()
        }
        
        try:
            # Extract RTP streams info
            cmd_info = [
                "tshark", "-r", pcap_path,
                "-Y", "rtp",
                "-T", "fields",
                "-e", "rtp.ssrc",
                "-e", "ip.src",
                "-e", "ip.dst",
                "-e", "rtp.timestamp",
                "-e", "rtp.seq"
            ]
            
            info_result = subprocess.run(cmd_info, capture_output=True, text=True)
            
            # Extract actual RTP payloads to raw files
            cmd_extract = [
                "tshark", "-r", pcap_path,
                "-Y", "rtp",
                "-T", "json"
            ]
            
            extract_result = subprocess.run(cmd_extract, capture_output=True, text=True)
            
            if extract_result.returncode == 0:
                packets = json.loads(extract_result.stdout)
                
                # Group by SSRC (stream)
                streams = {}
                for packet in packets:
                    layers = packet.get('_source', {}).get('layers', {})
                    rtp_layer = layers.get('rtp', {})
                    ssrc = rtp_layer.get('rtp.ssrc')
                    
                    if ssrc:
                        if ssrc not in streams:
                            streams[ssrc] = {
                                "ssrc": ssrc,
                                "src_ip": layers.get('ip', {}).get('ip.src'),
                                "dst_ip": layers.get('ip', {}).get('ip.dst'),
                                "payloads": []
                            }
                        
                        # Extract payload (hex to binary)
                        payload_hex = rtp_layer.get('rtp.payload', '')
                        if payload_hex:
                            streams[ssrc]["payloads"].append(bytes.fromhex(payload_hex))
                
                # Save each stream
                for ssrc, stream_data in streams.items():
                    if stream_data["payloads"]:
                        raw_file = Path(output_dir) / f"rtp_stream_{ssrc}.raw"
                        
                        # Concatenate payloads
                        with open(raw_file, 'wb') as f:
                            for payload in stream_data["payloads"]:
                                f.write(payload)
                        
                        # Convert to WAV
                        wav_file = self._raw_to_wav(raw_file, output_dir)
                        
                        if wav_file:
                            # Encrypt the WAV file
                            encrypted_file = self._encrypt_media(wav_file)
                            
                            stream_data["raw_file"] = str(raw_file)
                            stream_data["wav_file"] = str(wav_file)
                            stream_data["encrypted_file"] = str(encrypted_file)
                            stream_data["packet_count"] = len(stream_data["payloads"])
                            
                            results["streams"].append(stream_data)
            
            results["metadata"]["pcap_size"] = os.path.getsize(pcap_path)
            results["metadata"]["stream_count"] = len(results["streams"])
            
        except Exception as e:
            self.logger.error(f"RTP extraction failed: {e}")
            results["error"] = str(e)
        
        return results
    
    def _raw_to_wav(self, raw_file: Path, output_dir: Path) -> Optional[Path]:
        """Convert raw audio to WAV using SoX"""
        try:
            wav_file = raw_file.with_suffix('.wav')
            
            # Assume G.711 u-law (common in VoIP)
            cmd = [
                "sox", "-t", "raw", "-r", "8000", "-c", "1", "-e", "u-law",
                str(raw_file), str(wav_file)
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True)
            
            if result.returncode == 0 and wav_file.exists():
                # Normalize to 16-bit PCM
                normalized_file = wav_file.with_stem(f"{wav_file.stem}_16bit")
                cmd_normalize = [
                    "sox", str(wav_file), "-b", "16", str(normalized_file)
                ]
                
                subprocess.run(cmd_normalize, capture_output=True)
                
                return normalized_file if normalized_file.exists() else wav_file
            
        except Exception as e:
            self.logger.error(f"RAW to WAV conversion failed: {e}")
        
        return None
    
    def _encrypt_media(self, media_file: Path) -> Path:
        """Encrypt media file with AES-256"""
        encrypted_file = media_file.with_suffix('.enc')
        
        try:
            with open(media_file, 'rb') as f:
                media_data = f.read()
            
            # Encrypt
            encrypted_data = self.cipher.encrypt(media_data)
            
            with open(encrypted_file, 'wb') as f:
                f.write(encrypted_data)
            
            # Add metadata header
            metadata = {
                "original_file": media_file.name,
                "encryption_time": datetime.utcnow().isoformat(),
                "size_bytes": len(encrypted_data)
            }
            
            meta_file = encrypted_file.with_suffix('.meta')
            with open(meta_file, 'w') as f:
                json.dump(metadata, f)
            
            return encrypted_file
            
        except Exception as e:
            self.logger.error(f"Media encryption failed: {e}")
            return media_file  # Return original if encryption fails
    
    def decrypt_media(self, encrypted_file: Path) -> Optional[Path]:
        """Decrypt media file"""
        decrypted_file = encrypted_file.with_suffix('.decrypted.wav')
        
        try:
            with open(encrypted_file, 'rb') as f:
                encrypted_data = f.read()
            
            # Decrypt
            decrypted_data = self.cipher.decrypt(encrypted_data)
            
            with open(decrypted_file, 'wb') as f:
                f.write(decrypted_data)
            
            return decrypted_file
            
        except Exception as e:
            self.logger.error(f"Media decryption failed: {e}")
            return None
    
    def cleanup(self):
        """Clean up temporary files"""
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)
