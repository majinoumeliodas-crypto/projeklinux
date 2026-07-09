import re
from datetime import datetime
from typing import List
from src.core.models import LogEntry
from src.services.logger import logger

class SnortParser:
    def __init__(self):
        # Example Snort Fast Log: 07/02-21:42:21.123456  [**] [1:1000001:1] SQL Injection Attempt [**] [Classification: Web Application Attack] [Priority: 1] {TCP} 192.168.1.10:50000 -> 192.168.1.20:80
        # This regex tries to capture all components robustly.
        self.log_pattern = re.compile(
            r'^(?P<timestamp>\d{2}/\d{2}-\d{2}:\d{2}:\d{2}\.\d+)\s+'
            r'\[\*\*\] \[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\] (?P<msg>.*?) \[\*\*\]\s*'
            r'(?:\[Classification: (?P<class>.*?)\]\s*)?'
            r'(?:\[Priority: (?P<prio>\d+)\]\s*)?'
            r'(?:\{(?P<proto>.*?)\}\s*)?'
            r'(?P<src_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<src_port>\d+))?\s*->\s*'
            r'(?P<dst_ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<dst_port>\d+))?'
        )

    def parse_line(self, line: str, current_year: int = datetime.now().year) -> LogEntry:
        match = self.log_pattern.search(line)
        if not match:
            return None

        groups = match.groupdict()
        
        # Parse timestamp (Snort fast log usually doesn't include year, so we provide it)
        ts_str = f"{current_year}/{groups['timestamp']}"
        try:
            timestamp = datetime.strptime(ts_str, "%Y/%m/%d-%H:%M:%S.%f")
        except ValueError:
            timestamp = datetime.now() # Fallback

        return LogEntry(
            timestamp=timestamp,
            generator_id=int(groups['gid']),
            signature_id=int(groups['sid']),
            signature_rev=int(groups['rev']),
            message=groups['msg'].strip(),
            classification=groups['class'] if groups['class'] else "Unknown",
            priority=int(groups['prio']) if groups['prio'] else 0,
            protocol=groups['proto'] if groups['proto'] else "Unknown",
            src_ip=groups['src_ip'],
            src_port=int(groups['src_port']) if groups['src_port'] else None,
            dst_ip=groups['dst_ip'],
            dst_port=int(groups['dst_port']) if groups['dst_port'] else None,
            raw_log=line.strip()
        )

    def parse_file(self, file_path: str) -> List[LogEntry]:
        entries = []
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                for line in f:
                    entry = self.parse_line(line)
                    if entry:
                        entries.append(entry)
            logger.info(f"Successfully parsed {len(entries)} entries from {file_path}")
        except Exception as e:
            logger.error(f"Error parsing file {file_path}: {e}")
        return entries
