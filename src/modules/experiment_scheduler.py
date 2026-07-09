import time
from datetime import datetime
import os
import pandas as pd

from src.services.logger import logger
from src.data.database import DatabaseManager
from src.modules.parser import SnortParser
from src.modules.analyzer import LogAnalyzer
from src.modules.evaluator import Evaluator
from src.modules.reporter import Reporter
from src.config.settings import GROUND_TRUTH_FILE, TARGET_IP

class ExperimentScheduler:
    def __init__(self, db_manager: DatabaseManager = None):
        self.db_manager = db_manager or DatabaseManager()
        self.current_experiment = None
        self.current_index = 0
        self.total_experiments = 100

    def _update_state(self, status: str):
        if self.current_experiment:
            self.current_experiment['Experiment_Status'] = status
            
            exp_row = {
                'experiment_id': self.current_experiment.get('Scenario_ID') or self.current_experiment.get('Experiment_ID'),
                'experiment_status': status,
                'category': self.current_experiment.get('Attack_Category') or self.current_experiment.get('Category'),
                'method': self.current_experiment.get('Attack_Method') or self.current_experiment.get('Method'),
                'tool': self.current_experiment.get('Tool'),
                'start_time': self.current_experiment.get('Start_Time'),
                'end_time': self.current_experiment.get('End_Time'),
                'response_time': self.current_experiment.get('response_time'),
                'expected_detection': self.current_experiment.get('Expected_Detection')
            }
            exp_row = {k: v for k, v in exp_row.items() if v is not None}
            self.db_manager.upsert_experiment(exp_row)

    def start_experiment(self, experiment_metadata: dict, index: int):
        self.current_experiment = experiment_metadata
        self.current_index = index
        self._update_state("READY")
        
        cat = self.current_experiment.get('Attack_Category') or self.current_experiment.get('Category')
        meth = self.current_experiment.get('Attack_Method') or self.current_experiment.get('Method')
        repeat = self.current_experiment.get('Repeat_Number', 1)
        
        print("\n" + "="*50)
        print("AUTOMATED IDS RESEARCH FRAMEWORK".center(50))
        print("="*50)
        print(f"\nExperiment : {self.current_index} / 100\n")
        print(f"Category   : {cat}\n")
        print(f"Method     : {meth}\n")
        print(f"Repeat     : {repeat} / 5\n")
        print(f"Status     : RUNNING\n")
        print("-" * 35 + "\n")
        
        self._update_state("RUNNING")

    def record_start_time(self):
        start_time = datetime.now()
        self.current_experiment['Start_Time'] = start_time.strftime("%Y-%m-%d %H:%M:%S")
        self.current_experiment['_start_ts'] = time.time()
        self._update_state("RUNNING")
        self._append_to_ground_truth()

    def _append_to_ground_truth(self):
        if not self.current_experiment or 'Start_Time' not in self.current_experiment:
            return
            
        file_exists = os.path.exists(GROUND_TRUTH_FILE)
        
        exp_id = self.current_experiment.get('Scenario_ID') or self.current_experiment.get('Experiment_ID')
        cat = self.current_experiment.get('Attack_Category') or self.current_experiment.get('Category')
        meth = self.current_experiment.get('Attack_Method') or self.current_experiment.get('Method')
        
        new_entry = {
            'Scenario_ID': exp_id,
            'expected_label': 'Attack' if cat != 'Normal Traffic' else 'Normal',
            'Attack_Category': cat,
            'Attack_Method': meth,
            'Target': TARGET_IP,
            'Tool': self.current_experiment.get('Tool'),
            'expected_detection': self.current_experiment.get('Expected_Detection'),
            'Timestamp': self.current_experiment['Start_Time']
        }
        
        df = pd.DataFrame([new_entry])
        df.to_csv(GROUND_TRUTH_FILE, mode='a', header=not file_exists, index=False)

    def record_end_time(self):
        end_time = datetime.now()
        self.current_experiment['End_Time'] = end_time.strftime("%Y-%m-%d %H:%M:%S")
        if '_start_ts' in self.current_experiment:
            self.current_experiment['response_time'] = time.time() - self.current_experiment['_start_ts']
        self._update_state("LOG_IMPORTED")

    def process_logs(self, log_file_path: str):
        print("Parsing...")
        self._update_state("PARSING")
        if not log_file_path or not os.path.exists(log_file_path):
            logger.error(f"Log file not found: {log_file_path}")
            return
            
        try:
            parser = SnortParser()
            log_entries = parser.parse_file(log_file_path)
            
            if not log_entries:
                return

            print("Analyzing...")
            self._update_state("ANALYZING")
            analyzer = LogAnalyzer()
            
            for entry in log_entries:
                log_id = self.db_manager.insert_raw_log(entry)
                analysis_result = analyzer.analyze(entry, log_id)
                
                if self.current_experiment:
                    analysis_result.experiment_id = self.current_experiment.get('Scenario_ID') or self.current_experiment.get('Experiment_ID')
                    
                self.db_manager.insert_analysis_result(analysis_result)
        except Exception as e:
            logger.error(f"Error during parsing/analyzing: {e}")
            raise e

    def evaluate(self):
        print("Evaluating...")
        self._update_state("EVALUATED")
        evaluator = Evaluator(self.db_manager)
        evaluator.evaluate()
        return evaluator.calculate_metrics()

    def generate_report(self):
        print("Generating Report...")
        self._update_state("REPORTED")
        evaluator = Evaluator(self.db_manager)
        metrics = evaluator.calculate_metrics()
        reporter = Reporter(self.db_manager)
        reporter.generate_excel(metrics)

    def finish_experiment(self, status="COMPLETED"):
        self._update_state(status)
        elapsed = self.current_experiment.get('response_time', 0.0)
        print(f"\n✔ {status}")
        print(f"\nElapsed : {elapsed:.2f} s\n")
        print("="*50 + "\n")
        self.current_experiment = None
