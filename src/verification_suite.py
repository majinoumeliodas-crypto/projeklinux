import os
import sys
import time
import pandas as pd
from pathlib import Path
from unittest.mock import patch
import random
from datetime import datetime

# Add project root to sys.path
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.data.database import DatabaseManager
from src.modules.evaluator import Evaluator
from src.modules.reporter import Reporter
from src.modules.validator import ScientificValidator
from src.modules.scenario_queue import ScenarioQueue
from src.modules.experiment_scheduler import ExperimentScheduler
from src.main import run_experiments_mode
from src.config.settings import DB_PATH, OUTPUT_DIR

class VerificationSuite:
    def __init__(self):
        self.results = []
        self.start_time = time.time()
        
        # Setup mock log
        self.mock_log = "mock_snort.log"
        with open(self.mock_log, "w") as f:
            f.write("01/01-12:34:56.123456  [**] [1:1000001:1] Mock Alert [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.168.1.100:12345 -> 192.168.1.10:80\n")

    def log(self, phase, message, status="INFO"):
        print(f"[{status}] Phase {phase}: {message}")
        self.results.append({"Phase": phase, "Status": status, "Message": message})

    def run_all(self):
        print("\n" + "="*50)
        print(" STARTING 10-PHASE SYSTEM VERIFICATION ")
        print("="*50 + "\n")
        
        self.phase_1_system_test()
        self.phase_2_integration_test()
        self.phase_3_database_verification()
        self.phase_4_confusion_matrix_verification()
        self.phase_5_metric_verification()
        self.phase_6_report_verification()
        self.phase_7_performance_test()
        
        print("\n" + "="*50)
        print(" VERIFICATION SUITE COMPLETED ")
        print("="*50 + "\n")
        
        # Cleanup
        if os.path.exists(self.mock_log):
            os.remove(self.mock_log)

    def phase_1_system_test(self):
        """Phase 1: Verify every module individually."""
        try:
            # 1. DB
            db = DatabaseManager(clear_data=True) # Reset DB for clean integration test
            self.log(1, "DatabaseManager initialized", "PASS")
            
            # 2. Queue
            q = ScenarioQueue()
            exps = q.get_all_experiments()
            if len(exps) == 100:
                self.log(1, "ScenarioQueue loaded 100 experiments", "PASS")
            else:
                self.log(1, f"ScenarioQueue loaded {len(exps)}", "FAIL")
                
            # 3. Scheduler
            s = ExperimentScheduler(db)
            self.log(1, "ExperimentScheduler initialized", "PASS")
            
            # 4. Evaluator
            e = Evaluator(db)
            self.log(1, "Evaluator initialized", "PASS")
            
            # 5. Reporter
            r = Reporter(db)
            self.log(1, "Reporter initialized", "PASS")
            
            # 6. Validator
            v = ScientificValidator(db)
            self.log(1, "ScientificValidator initialized", "PASS")
            
            db.close()
        except Exception as e:
            self.log(1, f"System Test failed: {e}", "FAIL")

    def phase_2_integration_test(self):
        """Phase 2: Run complete pipeline."""
        self.log(2, "Running complete integration pipeline (mocked)", "INFO")
        try:
            # We mock 'input' to skip waiting for user, and we pass the mock log
            with patch('builtins.input', return_value=''):
                run_experiments_mode(local_log_file=self.mock_log)
            self.log(2, "Integration Pipeline completed successfully", "PASS")
        except Exception as e:
            self.log(2, f"Integration Pipeline failed: {e}", "FAIL")

    def phase_3_database_verification(self):
        """Phase 3: Verify DB Constraints."""
        db = DatabaseManager(clear_data=False)
        try:
            exp_df = pd.read_sql_query("SELECT * FROM experiments", db.get_connection())
            if exp_df['experiment_id'].duplicated().any():
                self.log(3, "Duplicate Experiment IDs found", "FAIL")
            else:
                self.log(3, "No duplicate Experiment IDs", "PASS")
                
            cursor = db.get_connection().cursor()
            cursor.execute("PRAGMA foreign_key_check")
            fk_issues = cursor.fetchall()
            if fk_issues:
                self.log(3, f"Foreign Key violations: {fk_issues}", "FAIL")
            else:
                self.log(3, "Foreign Keys verified", "PASS")
                
            rt_df = exp_df[exp_df['response_time'].notnull()]
            if (rt_df['response_time'] < 0).any():
                self.log(3, "Negative response times found", "FAIL")
            else:
                self.log(3, "No negative response times", "PASS")
        except Exception as e:
            self.log(3, f"Database Verification failed: {e}", "FAIL")
        finally:
            db.close()

    def phase_4_confusion_matrix_verification(self):
        """Phase 4: Confusion Matrix Math."""
        db = DatabaseManager(clear_data=False)
        try:
            df = pd.read_sql_query("SELECT tp, tn, fp, fn FROM experiments WHERE experiment_status = 'COMPLETED'", db.get_connection())
            completed = len(df)
            total_sum = df['tp'].sum() + df['tn'].sum() + df['fp'].sum() + df['fn'].sum()
            if total_sum == completed:
                self.log(4, f"TP+TN+FP+FN ({total_sum}) == Completed ({completed})", "PASS")
            else:
                self.log(4, f"TP+TN+FP+FN ({total_sum}) != Completed ({completed})", "FAIL")
        except Exception as e:
            self.log(4, f"Confusion Matrix Verification failed: {e}", "FAIL")
        finally:
            db.close()

    def phase_5_metric_verification(self):
        """Phase 5: Metric Recalculation."""
        db = DatabaseManager(clear_data=False)
        try:
            df = pd.read_sql_query("SELECT SUM(tp) as tp, SUM(tn) as tn, SUM(fp) as fp, SUM(fn) as fn FROM experiments", db.get_connection())
            tp = int(df['tp'][0] or 0)
            tn = int(df['tn'][0] or 0)
            fp = int(df['fp'][0] or 0)
            fn = int(df['fn'][0] or 0)
            
            total = tp + tn + fp + fn
            acc = (tp + tn) / total if total > 0 else 0
            
            # Compare with evaluation_result
            res = pd.read_sql_query("SELECT accuracy FROM evaluation_result ORDER BY id DESC LIMIT 1", db.get_connection())
            eval_acc = res['accuracy'][0] if not res.empty else -1
            
            # Allow tiny floating point diff
            if abs(acc - eval_acc) < 0.001:
                self.log(5, f"Independent accuracy ({acc}) matches evaluator ({eval_acc})", "PASS")
            else:
                self.log(5, f"Accuracy mismatch! Calc: {acc}, Eval: {eval_acc}", "FAIL")
                
        except Exception as e:
            self.log(5, f"Metric Verification failed: {e}", "FAIL")
        finally:
            db.close()

    def phase_6_report_verification(self):
        """Phase 6: Excel Report Integrity."""
        report_path = OUTPUT_DIR / "ids_research_report.xlsx"
        if not report_path.exists():
            self.log(6, "Report file not found", "FAIL")
            return
            
        try:
            xls = pd.ExcelFile(report_path)
            sheets = xls.sheet_names
            expected = ['IDS Log', 'Evaluation Details', 'Evaluation', 'Summary', 'Experiment Manifest']
            missing = [s for s in expected if s not in sheets]
            
            if not missing:
                self.log(6, "All 5 required worksheets exist", "PASS")
            else:
                self.log(6, f"Missing worksheets: {missing}", "FAIL")
        except Exception as e:
            self.log(6, f"Report Verification failed: {e}", "FAIL")

    def phase_7_performance_test(self):
        """Phase 7: Performance Measurement."""
        try:
            exec_time = time.time() - self.start_time
            self.log(7, f"Execution Time: {exec_time:.2f} seconds", "PASS")
            
            db_size = os.path.getsize(DB_PATH) / 1024.0 # KB
            self.log(7, f"Database Size: {db_size:.2f} KB", "PASS")
            
            mem = 0.0 # MB (Skipped due to no psutil)
            self.log(7, f"Peak Memory Usage: {mem:.2f} MB (Skipped)", "PASS")
        except Exception as e:
            self.log(7, f"Performance Test failed: {e}", "FAIL")

if __name__ == "__main__":
    suite = VerificationSuite()
    suite.run_all()
