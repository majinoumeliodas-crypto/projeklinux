import pytest
from src.modules.parser import SnortParser
from src.core.models import LogEntry
from datetime import datetime

def test_parse_valid_snort_log():
    parser = SnortParser()
    log_line = "07/02-21:42:21.123456  [**] [1:1000001:1] SQL Injection Attempt [**] [Classification: Web Application Attack] [Priority: 1] {TCP} 192.168.1.10:50000 -> 192.168.1.20:80"
    
    entry = parser.parse_line(log_line, current_year=2024)
    
    assert entry is not None
    assert isinstance(entry, LogEntry)
    assert entry.signature_id == 1000001
    assert entry.message == "SQL Injection Attempt"
    assert entry.classification == "Web Application Attack"
    assert entry.priority == 1
    assert entry.protocol == "TCP"
    assert entry.src_ip == "192.168.1.10"
    assert entry.src_port == 50000
    assert entry.dst_ip == "192.168.1.20"
    assert entry.dst_port == 80

def test_parse_snort_log_without_classification():
    parser = SnortParser()
    log_line = "07/02-21:42:21.123456  [**] [1:1000002:2] Nmap Port Scan [**] {TCP} 192.168.1.10:50000 -> 192.168.1.20:80"
    
    entry = parser.parse_line(log_line)
    
    assert entry is not None
    assert entry.signature_id == 1000002
    assert entry.message == "Nmap Port Scan"
    assert entry.classification == "Unknown"
    assert entry.priority == 0
