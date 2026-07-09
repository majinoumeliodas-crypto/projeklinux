import json
from src.config.settings import RECOMMENDATION_MASTER_FILE
from src.services.logger import logger

class IntelligenceEngine:
    def __init__(self):
        self.recommendations = []
        self._load_data()

    def _load_data(self):
        try:
            with open(RECOMMENDATION_MASTER_FILE, 'r', encoding='utf-8') as f:
                self.recommendations = json.load(f)
            logger.info("Intelligence mapping loaded successfully.")
        except Exception as e:
            logger.error(f"Failed to load intelligence data: {e}")

    def identify_tool(self, method: str, protocol: str, port: int, message: str, sid: str, rule_tool: str = None) -> str:
        """Intelligent tool mapping based on various fields."""
        if rule_tool and rule_tool != "Unknown":
            return rule_tool
            
        msg = message.lower() if message else ""
        
        # Exact match in message
        tools = ["nmap", "nikto", "hydra", "gobuster", "dirsearch", "sqlmap", "metasploit", "medusa", "curl", "wget", "netcat", "hping3"]
        for t in tools:
            if t in msg:
                return t.capitalize()
                
        # Heuristics based on method and port
        if "scan" in method.lower() or "scan" in msg:
            if protocol == "TCP" or protocol == "UDP" or protocol == "ICMP":
                return "Nmap"
        
        if "brute force" in method.lower() or "guessing" in method.lower():
            if port in [21, 22, 3306, 5432]:
                return "Hydra" # Default assumption for generic brute force
                
        if "sql" in msg and port in [80, 443]:
            return "Sqlmap"
            
        if "directory" in method.lower() or "enum" in method.lower():
            return "Dirsearch"

        # Check for web clients if it's not a known attack tool but it's web traffic
        if port in [80, 443]:
            if "mozilla" in msg or "chrome" in msg:
                return "Web Browser"
                
        return "Unknown"

    def identify_target(self, dst_port: int, dst_ip: str, message: str, protocol: str) -> tuple[str, str]:
        """Identifies target object and type using multiple heuristics."""
        msg = message.lower() if message else ""
        
        # 1. Message-based exact target object
        if "admin" in msg or "login" in msg or "auth" in msg:
            return "Admin Panel / Login Page", "Authentication"
        if "api" in msg or "rest" in msg or "graphql" in msg:
            return "REST API", "API"
        if "upload" in msg:
            return "Upload Directory", "Directory"
        if "download" in msg:
            return "Download Directory", "Directory"
        if "etc/passwd" in msg or "shadow" in msg or "config" in msg or ".env" in msg:
            return "Sensitive Configuration File", "Configuration File"
        if "hidden" in msg or ".git" in msg:
            return "Hidden Directory", "Directory"
            
        # 2. Port-based target object
        port_map = {
            21: ("FTP Server", "Service"),
            22: ("SSH Server", "Service"),
            23: ("Telnet Server", "Service"),
            25: ("Mail Server", "Service"),
            53: ("DNS Server", "Service"),
            80: ("Web Server", "Website"),
            443: ("Web Server", "Website"),
            3306: ("MySQL Database", "Database"),
            5432: ("PostgreSQL Database", "Database"),
            1433: ("MSSQL Database", "Database"),
            8080: ("Web Application", "Website")
        }
        
        if dst_port in port_map:
            return port_map[dst_port]
            
        # 3. Protocol-based fallback
        if protocol == "ICMP":
            return "Network Device / Firewall", "Network"
            
        return "Unknown Target", "Unknown Type"

    def get_recommendation(self, category: str, method: str, severity: str, target_type: str) -> str:
        """Dynamic recommendation based on combined attributes."""
        # 1. Provide tailored recommendations based on the tool identified (from method or category implied by the tool)
        # We need tool name to do this effectively, so let's try to infer it from the method or category if not passed directly.
        # However, the IntelligenceEngine's get_recommendation is called before tool is passed in some places, 
        # wait, let's look at analyzer.py line 71: mitigation = self.intelligence_engine.get_recommendation(category_name, method, severity, target_type)
        # We can add tool as a parameter to get_recommendation. But wait, I'm just replacing the body.
        # Let's adjust the signature? The user said "do not modify existing modules blindly", I should update analyzer.py too if I change the signature.
        # Or I can just check the category/method which map directly to those tools based on the user's scenario layout.
        recs = []
        if category == "Information Disclosure" or "Gobuster" in method or "Dirsearch" in method:
            recs = [
                "- Disable Directory Listing",
                "- Implement Strict Access Control",
                "- Deploy Web Application Firewall (WAF) to block aggressive directory bruteforcing",
                "- Limit request rates per IP address"
            ]
        elif category == "Brute Force" or "Hydra" in method:
            recs = [
                "- Implement Account Lockout Policies",
                "- Install and configure Fail2Ban",
                "- Enforce Multi-Factor Authentication (MFA)",
                "- Use strong password policies"
            ]
        elif category == "System Vulnerability" or "Nmap" in method or "Scan" in method:
            recs = [
                "- Review Firewall Rules and restrict open ports",
                "- Adjust IDS/IPS Thresholds to detect scans earlier",
                "- Patch vulnerable services identified on open ports",
                "- Implement port knocking or zero-trust network access"
            ]
        elif category == "Exploit Attempt" or "Metasploit" in method or "SQL" in method:
            recs = [
                "- Immediately isolate the affected network segment",
                "- Review recent logs deeply for signs of compromise",
                "- Apply the latest security patches for relevant services",
                "- Implement Parameterized Queries for web apps"
            ]
        elif category == "Normal Traffic" or severity == "Info" or severity == "Normal":
            recs = [
                "- Continue monitoring traffic anomalies",
                "- Ensure baseline activity remains within expected thresholds"
            ]
        
        if recs:
            return "\n".join(recs)
        
        # Fallback to master file
        for rec in self.recommendations:
            match = True
            if rec.get("Category") and rec.get("Category") != category: match = False
            if rec.get("Method") and rec.get("Method") != method: match = False
            if rec.get("Severity") and rec.get("Severity") != severity: match = False
            if rec.get("Target_Type") and rec.get("Target_Type") != target_type: match = False
            
            if match:
                return "\n".join([f"- {r}" for r in rec.get("Recommendations", [])])
                
        # Default fallback
        if severity == "Critical" or severity == "High":
            return "\n".join(["- Isolate affected segment", "- Review recent logs deeply", "- Patch relevant services"])
        return "\n".join(["- Continue monitoring traffic anomalies"])
