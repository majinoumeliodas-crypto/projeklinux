from dataclasses import dataclass
from typing import Optional
from datetime import datetime

@dataclass
class LogEntry:
    """Represents a single parsed line from a Snort log file."""
    timestamp: datetime
    generator_id: int
    signature_id: int
    signature_rev: int
    message: str
    classification: str
    priority: int
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    raw_log: str

@dataclass
class AnalysisResult:
    """Represents the enriched and analyzed data from a raw LogEntry."""
    log_id: int
    scenario_id: str
    category: str
    method: str
    tool: str
    target: str
    target_type: str
    severity: str
    mitigation: str
    src_ip_label: str
    src_location: str
    action: str
    detection_status: str
    response_time: Optional[float] = None
    experiment_id: Optional[str] = None
    is_true_positive: Optional[bool] = None  # Deprecated in favor of detection_status but kept for backward compatibility

@dataclass
class GroundTruth:
    """Represents an expected attack scenario from the ground truth dataset."""
    start_time: datetime
    end_time: datetime
    expected_category: str
    attacker_ip: str
    target_ip: str
