import json
from src.config.settings import SCENARIO_MASTER_FILE
from src.services.logger import logger

class ScenarioEngine:
    def __init__(self):
        self.scenarios = []
        self._load_scenarios()

    def _load_scenarios(self):
        try:
            with open(SCENARIO_MASTER_FILE, 'r', encoding='utf-8') as f:
                self.scenarios = json.load(f)
            logger.info(f"Loaded {len(self.scenarios)} scenarios.")
        except Exception as e:
            logger.error(f"Failed to load scenarios: {e}")

    def find_scenario(self, sid: str, category: str, method: str):
        """
        Tries to match a log entry to a scenario ID based on SID or combination of category and method.
        """
        for s in self.scenarios:
            if sid and int(sid) in s.get("Snort_SID", []):
                return s
        
        # Fallback to category and method matching if SID is not in scenario master
        for s in self.scenarios:
            if s.get("Attack_Category") == category and s.get("Attack_Method") == method:
                return s
                
        return None
