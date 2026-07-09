import json
import os
from typing import List, Dict
from src.config.settings import SCENARIO_MASTER_FILE
from src.services.logger import logger

class ScenarioQueue:
    def __init__(self):
        self.experiments = self._load_queue()

    def _load_queue(self) -> List[Dict]:
        """
        Loads the 100 experiment test cases from the scenario_master.json.
        """
        if not os.path.exists(SCENARIO_MASTER_FILE):
            logger.error(f"Scenario master file not found: {SCENARIO_MASTER_FILE}")
            return []
            
        try:
            with open(SCENARIO_MASTER_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
            logger.info(f"Loaded {len(data)} experiments from {SCENARIO_MASTER_FILE}")
            return data
        except Exception as e:
            logger.error(f"Failed to load scenario master file: {e}")
            return []

    def get_all_experiments(self) -> List[Dict]:
        return self.experiments
