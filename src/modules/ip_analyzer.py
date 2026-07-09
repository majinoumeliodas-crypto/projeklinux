from src.config.settings import ATTACKER_IP, IDS_IP, TARGET_IP, INTERNAL_NETWORK
import ipaddress

class IPAnalyzer:
    def __init__(self):
        self.attacker_ip = ATTACKER_IP
        self.ids_ip = IDS_IP
        self.target_ip = TARGET_IP
        
        try:
            self.internal_net = ipaddress.IPv4Network(INTERNAL_NETWORK)
        except:
            self.internal_net = None

    def analyze_source(self, src_ip: str) -> tuple[str, str]:
        """
        Returns (Source IP Label, Source Location)
        """
        if src_ip == self.attacker_ip:
            return "Known Attacker", "Attacker VM"
        elif src_ip == self.ids_ip:
            return "IDS Interface", "IDS VM"
        elif src_ip == self.target_ip:
            return "Target Interface", "Target VM"
        
        # Check if internal
        try:
            if self.internal_net and ipaddress.IPv4Address(src_ip) in self.internal_net:
                return "Internal Device", "Internal Network"
        except:
            pass
            
        return "External/Unknown", "Unknown"
