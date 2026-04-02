from fastapi import APIRouter, File, UploadFile, BackgroundTasks
from typing import List, Dict, Any, Optional
import whisper
import torch
from pyannote.audio import Pipeline
from pyannote.core import Segment
import tempfile
import os
from pathlib import Path
import json
import asyncio
from datetime import datetime
import logging
from elasticsearch import Elasticsearch
import numpy as np
from dataclasses import dataclass
from typing import BinaryIO

router = APIRouter(prefix="/audio", tags=["audio_intelligence"])

@dataclass
class AudioAnalysisResult:
    """Result container for audio analysis"""
    file_path: str
    transcript: str
    segments: List[Dict]
    speakers: List[Dict]
    emotions: Optional[Dict]
    metadata: Dict
    processing_time: float

class AudioIntelligencePipeline:
    """GPU-accelerated audio intelligence pipeline"""
    
    def __init__(self):
        self.logger = logging.getLogger("overwatch.audio_intel")
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        
        # Initialize Whisper model
        self.logger.info(f"Loading Whisper model on {self.device}...")
        self.whisper_model = whisper.load_model(
            "large-v3",
            device=self.device,
            download_root="/models/whisper"
        )
        
        # Initialize Pyannote pipeline for speaker diarization
        self.logger.info("Loading Pyannote speaker diarization model...")
        self.diarization_pipeline = Pipeline.from_pretrained(
            "pyannote/speaker-diarization-3.1",
            use_auth_token=os.getenv("HUGGINGFACE_TOKEN"),
            cache_dir="/models/pyannote"
        )
        
        # Initialize Elasticsearch client
        self.es = Elasticsearch(
            [os.getenv("ELASTICSEARCH_URL", "http://elasticsearch:9200")],
            verify_certs=False
        )
        
        # Create Elasticsearch index if not exists
        self._create_es_index()
    
    def _create_es_index(self):
        """Create Elasticsearch index for audio transcripts"""
        index_name = "audio-transcripts"
        
        if not self.es.indices.exists(index=index_name):
            mapping = {
                "mappings": {
                    "properties": {
                        "transcript": {
                            "type": "text",
                            "analyzer": "standard",
                            "fields": {
                                "keyword": {"type": "keyword"}
                            }
                        },
                        "speakers": {
                            "type": "nested",
                            "properties": {
                                "speaker": {"type": "keyword"},
                                "segments": {
                                    "type": "nested",
                                    "properties": {
                                        "start": {"type": "float"},
                                        "end": {"type": "float"},
                                        "text": {"type": "text"}
                                    }
                                }
                            }
                        },
                        "emotions": {
                            "type": "nested",
                            "properties": {
                                "emotion": {"type": "keyword"},
                                "confidence": {"type": "float"},
                                "timestamp": {"type": "float"}
                            }
                        },
                        "metadata": {
                            "type": "object",
                            "properties": {
                                "file_path": {"type": "keyword"},
                                "duration": {"type": "float"},
                                "sample_rate": {"type": "integer"},
                                "channels": {"type": "integer"},
                                "source": {"type": "keyword"}
                            }
                        },
                        "timestamp": {"type": "date"},
                        "analysis_id": {"type": "keyword"},
                        "security_flags": {
                            "type": "nested",
                            "properties": {
                                "flag": {"type": "keyword"},
                                "confidence": {"type": "float"},
                                "segment": {
                                    "type": "object",
                                    "properties": {
                                        "start": {"type": "float"},
                                        "end": {"type": "float"}
                                    }
                                }
                            }
                        }
                    }
                },
                "settings": {
                    "number_of_shards": 2,
                    "number_of_replicas": 1
                }
            }
            
            self.es.indices.create(index=index_name, body=mapping)
            self.logger.info(f"Created Elasticsearch index: {index_name}")
    
    async def analyze_audio(self, audio_file: BinaryIO, 
                           analysis_types: List[str] = None,
                           source: str = "upload") -> AudioAnalysisResult:
        """
        Analyze audio file with multiple AI models
        
        Args:
            audio_file: Audio file bytes
            analysis_types: List of analyses to perform
            source: Source of audio (upload, pcap, etc.)
        
        Returns:
            Analysis results
        """
        start_time = datetime.now()
        
        if analysis_types is None:
            analysis_types = ["speech_to_text", "speaker_diarization"]
        
        # Save audio to temp file
        with tempfile.NamedTemporaryFile(suffix=".wav", delete=False) as tmp:
            tmp.write(audio_file.read())
            audio_path = tmp.name
        
        try:
            result = AudioAnalysisResult(
                file_path=audio_path,
                transcript="",
                segments=[],
                speakers=[],
                emotions=None,
                metadata={},
                processing_time=0
            )
            
            # Get audio metadata
            result.metadata = await self._get_audio_metadata(audio_path)
            result.metadata["source"] = source
            
            # Perform requested analyses
            if "speech_to_text" in analysis_types:
                transcript_result = await self._transcribe_audio(audio_path)
                result.transcript = transcript_result["text"]
                result.segments = transcript_result["segments"]
            
            if "speaker_diarization" in analysis_types:
                diarization_result = await self._diarize_speakers(audio_path)
                result.speakers = diarization_result
            
            if "emotion_detection" in analysis_types:
                emotion_result = await self._detect_emotions(audio_path)
                result.emotions = emotion_result
            
            # Apply security analysis
            security_flags = await self._analyze_for_threats(result)
            result.metadata["security_flags"] = security_flags
            
            # Index in Elasticsearch
            await self._index_results(result)
            
            # Calculate processing time
            result.processing_time = (datetime.now() - start_time).total_seconds()
            
            return result
            
        finally:
            # Clean up temp file
            if os.path.exists(audio_path):
                os.unlink(audio_path)
    
    async def _transcribe_audio(self, audio_path: str) -> Dict[str, Any]:
        """Transcribe audio using Whisper"""
        try:
            # Load audio
            audio = whisper.load_audio(audio_path)
            
            # Transcribe
            result = self.whisper_model.transcribe(
                audio,
                language="en",
                task="transcribe",
                temperature=0.0,
                best_of=5,
                beam_size=5,
                fp16=(self.device == "cuda")
            )
            
            return {
                "text": result["text"],
                "segments": [
                    {
                        "start": segment["start"],
                        "end": segment["end"],
                        "text": segment["text"],
                        "confidence": segment.get("confidence", 0.0)
                    }
                    for segment in result["segments"]
                ]
            }
            
        except Exception as e:
            self.logger.error(f"Transcription failed: {e}")
            return {"text": "", "segments": []}
    
    async def _diarize_speakers(self, audio_path: str) -> List[Dict]:
        """Perform speaker diarization using Pyannote"""
        try:
            # Apply diarization pipeline
            diarization = self.diarization_pipeline(audio_path)
            
            speakers = []
            current_speaker = None
            current_segment = None
            
            for turn, _, speaker in diarization.itertracks(yield_label=True):
                if current_speaker != speaker:
                    if current_segment:
                        speakers.append(current_segment)
                    
                    current_speaker = speaker
                    current_segment = {
                        "speaker": speaker,
                        "segments": [{
                            "start": float(turn.start),
                            "end": float(turn.end)
                        }]
                    }
                else:
                    current_segment["segments"].append({
                        "start": float(turn.start),
                        "end": float(turn.end)
                    })
            
            # Add final segment
            if current_segment:
                speakers.append(current_segment)
            
            # Align speaker segments with transcription
            speakers = await self._align_speakers_with_transcription(
                audio_path, speakers
            )
            
            return speakers
            
        except Exception as e:
            self.logger.error(f"Speaker diarization failed: {e}")
            return []
    
    async def _align_speakers_with_transcription(self, audio_path: str, 
                                                speakers: List[Dict]) -> List[Dict]:
        """Align speaker diarization with transcription segments"""
        try:
            # Get transcription for alignment
            transcript_result = await self._transcribe_audio(audio_path)
            transcript_segments = transcript_result["segments"]
            
            # Assign text to speaker segments
            for speaker in speakers:
                speaker["text"] = ""
                for segment in speaker["segments"]:
                    segment_text = []
                    
                    # Find overlapping transcription segments
                    for ts in transcript_segments:
                        if (ts["start"] <= segment["end"] and 
                            ts["end"] >= segment["start"]):
                            # Calculate overlap
                            overlap_start = max(ts["start"], segment["start"])
                            overlap_end = min(ts["end"], segment["end"])
                            overlap_duration = overlap_end - overlap_start
                            
                            if overlap_duration > 0:
                                # Add proportional text
                                segment_duration = segment["end"] - segment["start"]
                                if segment_duration > 0:
                                    proportion = overlap_duration / segment_duration
                                    # Simple approximation: take full text if overlap > 50%
                                    if proportion > 0.5:
                                        segment_text.append(ts["text"])
                    
                    segment["text"] = " ".join(segment_text)
                    speaker["text"] += " " + segment["text"]
                
                speaker["text"] = speaker["text"].strip()
            
            return speakers
            
        except Exception as e:
            self.logger.error(f"Speaker-transcription alignment failed: {e}")
            return speakers
    
    async def _detect_emotions(self, audio_path: str) -> Dict[str, Any]:
        """Detect emotions in audio (placeholder for emotion detection model)"""
        # This would integrate with a dedicated emotion detection model
        # For now, return mock data
        
        return {
            "emotions": [
                {"emotion": "neutral", "confidence": 0.7, "timestamp": 0.0},
                {"emotion": "angry", "confidence": 0.3, "timestamp": 10.0}
            ],
            "dominant_emotion": "neutral",
            "emotion_changes": 1
        }
    
    async def _analyze_for_threats(self, result: AudioAnalysisResult) -> List[Dict]:
        """Analyze transcript for security threats"""
        threats = []
        
        # Keywords indicating potential threats
        threat_keywords = {
            "high": [
                "bomb", "explosive", "terror", "attack", "kill", "murder",
                "kidnap", "hostage", "weapon", "shoot", "assassinate"
            ],
            "medium": [
                "threat", "danger", "warning", "alert", "emergency",
                "dangerous", "suspicious", "illegal", "fraud", "scam"
            ],
            "low": [
                "secret", "confidential", "classified", "hidden",
                "private", "secure", "password", "code", "key"
            ]
        }
        
        transcript_lower = result.transcript.lower()
        
        for severity, keywords in threat_keywords.items():
            for keyword in keywords:
                if keyword in transcript_lower:
                    # Find position in transcript
                    start_pos = transcript_lower.find(keyword)
                    if start_pos != -1:
                        # Approximate timestamp (simplified)
                        duration = result.metadata.get("duration", 0)
                        if duration > 0:
                            # Estimate position in audio based on text position
                            position_ratio = start_pos / len(transcript_lower)
                            timestamp = position_ratio * duration
                            
                            threats.append({
                                "flag": f"keyword_{keyword}",
                                "confidence": 0.8,
                                "severity": severity,
                                "keyword": keyword,
                                "segment": {
                                    "start": timestamp - 5,
                                    "end": timestamp + 5
                                },
                                "context": transcript_lower[max(0, start_pos-50):start_pos+50]
                            })
        
        # Check for speaker anomalies
        if len(result.speakers) > 10:
            threats.append({
                "flag": "too_many_speakers",
                "confidence": 0.6,
                "severity": "medium",
                "description": f"Unusual number of speakers: {len(result.speakers)}",
                "segment": {"start": 0, "end": result.metadata.get("duration", 0)}
            })
        
        return threats
    
    async def _index_results(self, result: AudioAnalysisResult):
        """Index analysis results in Elasticsearch"""
        try:
            doc = {
                "transcript": result.transcript,
                "speakers": result.speakers,
                "emotions": result.emotions,
                "metadata": result.metadata,
                "timestamp": datetime.utcnow().isoformat(),
                "analysis_id": f"audio_{hash(result.file_path) % 1000000:06d}",
                "security_flags": result.metadata.get("security_flags", []),
                "processing_time": result.processing_time
            }
            
            self.es.index(
                index="audio-transcripts",
                document=doc,
                id=doc["analysis_id"]
            )
            
            self.logger.info(f"Indexed audio analysis: {doc['analysis_id']}")
            
        except Exception as e:
            self.logger.error(f"Elasticsearch indexing failed: {e}")
    
    async def _get_audio_metadata(self, audio_path: str) -> Dict[str, Any]:
        """Get audio file metadata"""
        try:
            import wave
            import audiofile
            
            with wave.open(audio_path, 'r') as wav:
                metadata = {
                    "duration": wav.getnframes() / wav.getframerate(),
                    "sample_rate": wav.getframerate(),
                    "channels": wav.getnchannels(),
                    "bits_per_sample": wav.getsampwidth() * 8,
                    "file_size": os.path.getsize(audio_path)
                }
            
            return metadata
            
        except Exception as e:
            self.logger.error(f"Metadata extraction failed: {e}")
            return {"error": str(e)}

# FastAPI Endpoints

@router.post("/analyze")
async def analyze_audio_endpoint(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    analysis_types: List[str] = None
):
    """Analyze uploaded audio file"""
    pipeline = AudioIntelligencePipeline()
    
    # Read file
    audio_bytes = await file.read()
    
    # Analyze
    result = await pipeline.analyze_audio(
        audio_bytes,
        analysis_types=analysis_types,
        source="upload"
    )
    
    return {
        "analysis_id": result.metadata.get("analysis_id"),
        "transcript": result.transcript[:1000] + "..." if len(result.transcript) > 1000 else result.transcript,
        "speaker_count": len(result.speakers),
        "security_flags": result.metadata.get("security_flags", []),
        "processing_time": result.processing_time,
        "metadata": result.metadata
    }

@router.get("/search")
async def search_transcripts(
    query: str,
    start_time: Optional[str] = None,
    end_time: Optional[str] = None,
    limit: int = 100
):
    """Search audio transcripts"""
    pipeline = AudioIntelligencePipeline()
    
    search_body = {
        "query": {
            "bool": {
                "must": [
                    {
                        "multi_match": {
                            "query": query,
                            "fields": ["transcript", "speakers.text"]
                        }
                    }
                ]
            }
        },
        "sort": [
            {"_score": {"order": "desc"}},
            {"timestamp": {"order": "desc"}}
        ],
        "size": limit
    }
    
    # Add time filter if provided
    if start_time or end_time:
        time_filter = {"range": {"timestamp": {}}}
        if start_time:
            time_filter["range"]["timestamp"]["gte"] = start_time
        if end_time:
            time_filter["range"]["timestamp"]["lte"] = end_time
        search_body["query"]["bool"]["filter"] = [time_filter]
    
    try:
        response = pipeline.es.search(
            index="audio-transcripts",
            body=search_body
        )
        
        results = []
        for hit in response["hits"]["hits"]:
            source = hit["_source"]
            results.append({
                "analysis_id": source.get("analysis_id"),
                "score": hit["_score"],
                "transcript_preview": source.get("transcript", "")[:500],
                "timestamp": source.get("timestamp"),
                "speaker_count": len(source.get("speakers", [])),
                "security_flags": source.get("security_flags", []),
                "metadata": source.get("metadata", {})
            })
        
        return {
            "query": query,
            "total": response["hits"]["total"]["value"],
            "results": results
        }
        
    except Exception as e:
        logging.error(f"Search failed: {e}")
        return {"error": str(e), "results": []}

@router.get("/threats/recent")
async def get_recent_threats(hours: int = 24):
    """Get recent security threats from audio analysis"""
    pipeline = AudioIntelligencePipeline()
    
    search_body = {
        "query": {
            "bool": {
                "must": [
                    {
                        "nested": {
                            "path": "security_flags",
                            "query": {
                                "exists": {"field": "security_flags"}
                            }
                        }
                    }
                ],
                "filter": [
                    {
                        "range": {
                            "timestamp": {
                                "gte": f"now-{hours}h"
                            }
                        }
                    }
                ]
            }
        },
        "sort": [{"timestamp": {"order": "desc"}}],
        "size": 50
    }
    
    try:
        response = pipeline.es.search(
            index="audio-transcripts",
            body=search_body
        )
        
        threats = []
        for hit in response["hits"]["hits"]:
            source = hit["_source"]
            for flag in source.get("security_flags", []):
                threats.append({
                    "analysis_id": source.get("analysis_id"),
                    "flag": flag.get("flag"),
                    "severity": flag.get("severity"),
                    "confidence": flag.get("confidence"),
                    "timestamp": source.get("timestamp"),
                    "context": flag.get("context", "")[:200]
                })
        
        return {
            "timeframe_hours": hours,
            "total_threats": len(threats),
            "threats": threats
        }
        
    except Exception as e:
        logging.error(f"Threat query failed: {e}")
        return {"error": str(e), "threats": []}
