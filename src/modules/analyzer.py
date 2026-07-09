import json
from src.core.models import LogEntry, AnalysisResult
from src.config.settings import MAPPINGS_FILE
from src.modules.scenario_engine import ScenarioEngine
from src.modules.intelligence_engine import IntelligenceEngine
from src.modules.ip_analyzer import IPAnalyzer
from src.services.logger import logger

class LogAnalyzer:
    def __init__(self):
        self.mappings_path = MAPPINGS_FILE
        self.categories = {}
        self.rules = {}
        self._load_mappings()
        
        self.scenario_engine = ScenarioEngine()
        self.intelligence_engine = IntelligenceEngine()
        self.ip_analyzer = IPAnalyzer()

    def _load_mappings(self):
        try:
            with open(self.mappings_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                self.categories = data.get("categories", {})
                for rule in data.get("rules", []):
                    self.rules[str(rule.get("sid"))] = rule
            logger.info("Analyzer rules loaded.")
        except Exception as e:
            logger.error(f"Failed to load analyzer rules: {e}")

    def analyze(self, log_entry: LogEntry, log_id: int) -> AnalysisResult:
        sid_str = str(log_entry.signature_id)
        
        # 1. Base Mapping from Rules
        category_name = "Unknown"
        method = "Unknown"
        severity = "Info"
        rule_tool = None

        if sid_str in self.rules:
            rule = self.rules[sid_str]
            category_name = rule.get("category", "Unknown")
            method = rule.get("method", "Unknown")
            rule_tool = rule.get("tool")
            if category_name in self.categories:
                severity = self.categories[category_name].get("severity", "Info")
        else:
            if "Nmap" in log_entry.message or "scan" in log_entry.message.lower():
                category_name = "Information Disclosure"
                method = "Port Scanning"
                severity = "Low"
            elif "SQL" in log_entry.message:
                category_name = "Exploit Attempt"
                method = "SQL Injection"
                severity = "Critical"

        # 2. IP Analysis
        src_label, src_loc = self.ip_analyzer.analyze_source(log_entry.src_ip)
        
        # 3. Target Identification
        target, target_type = self.intelligence_engine.identify_target(
            log_entry.dst_port, log_entry.dst_ip, log_entry.message, log_entry.protocol
        )
        
        # 4. Tool Identification
        tool = self.intelligence_engine.identify_tool(
            method, log_entry.protocol, log_entry.dst_port, log_entry.message, sid_str, rule_tool
        )
        
        # 5. Dynamic Recommendation
        mitigation = self.intelligence_engine.get_recommendation(category_name, method, severity, target_type)
        
        # 6. Scenario Mapping
        scenario = self.scenario_engine.find_scenario(sid_str, category_name, method)
        scenario_id = scenario.get("Scenario_ID", "Unknown") if scenario else "Unknown"

        # 7. Action Field Determination (Simple heuristic based on Snort action/priority)
        # Assuming block action if it's dropped, but snort logs usually just alert.
        action = "Detected" if severity in ["High", "Critical"] else "Suspicious"
        if severity == "Info": action = "Normal"

        return AnalysisResult(
            log_id=log_id,
            scenario_id=scenario_id,
            category=category_name,
            method=method,
            tool=tool,
            target=target,
            target_type=target_type,
            severity=severity,
            mitigation=mitigation,
            src_ip_label=src_label,
            src_location=src_loc,
            action=action,
            detection_status="Pending" # To be evaluated by Evaluator
        )
