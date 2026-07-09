import pandas as pd
from src.data.database import DatabaseManager
from src.config.settings import GROUND_TRUTH_FILE
from src.utils.helpers import (
    calculate_accuracy, calculate_precision, calculate_recall, 
    calculate_specificity, calculate_f1_score, calculate_fpr, calculate_fnr
)
from src.services.logger import logger

class Evaluator:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def evaluate(self):
        """
        Evaluates the framework at the Experiment-Level.
        TP: Attack exists and alert exists
        FN: Attack exists and no alert exists
        FP: No attack exists but alert exists
        TN: No attack exists and no alert exists
        """
        logger.info("Evaluating at the Experiment-Level...")
        
        cursor = self.db.get_connection().cursor()
        
        # Fetch all COMPLETED experiments
        query_exp = "SELECT * FROM experiments WHERE experiment_status = 'COMPLETED'"
        exp_df = pd.read_sql_query(query_exp, self.db.get_connection())
        
        if exp_df.empty:
            logger.warning("No COMPLETED experiments found for evaluation.")
            return

        for _, exp in exp_df.iterrows():
            exp_id = exp['experiment_id']
            is_attack = exp['category'] != 'Normal Traffic'
            
            # Fetch all logs generated during this experiment with their raw timestamps
            query_logs = """
                SELECT a.id, a.response_time, r.timestamp 
                FROM analyzed_logs a 
                JOIN raw_logs r ON a.log_id = r.id 
                WHERE a.experiment_id = ?
            """
            logs_df = pd.read_sql_query(query_logs, self.db.get_connection(), params=(exp_id,), parse_dates=['timestamp'])
            
            alerts_count = len(logs_df)
            
            tp = tn = fp = fn = 0
            detection_result = "Missed"
            avg_rt = None
            
            expected_detection = "Detected" if is_attack else "Normal"
            actual_detection = "Detected" if alerts_count > 0 else ("Missed" if is_attack else "Normal")
            
            # Extract timestamps as strings for SQLite
            min_ts = logs_df['timestamp'].min() if alerts_count > 0 else None
            max_ts = logs_df['timestamp'].max() if alerts_count > 0 else None
            first_alert_time = min_ts.strftime('%Y-%m-%d %H:%M:%S') if pd.notna(min_ts) else None
            last_alert_time = max_ts.strftime('%Y-%m-%d %H:%M:%S') if pd.notna(max_ts) else None
            
            confusion_matrix_class = "Unknown"
            
            if is_attack:
                if alerts_count > 0:
                    tp = 1
                    detection_result = "Detected"
                    avg_rt = logs_df['response_time'].mean() if 'response_time' in logs_df else None
                    confusion_matrix_class = "TP"
                    cursor.execute("UPDATE analyzed_logs SET detection_status = 'True Positive' WHERE experiment_id = ?", (exp_id,))
                else:
                    fn = 1
                    confusion_matrix_class = "FN"
            else: # Normal Traffic
                if alerts_count > 0:
                    fp = 1
                    detection_result = "Detected" # Technically detected an anomaly, but it's a false alarm
                    confusion_matrix_class = "FP"
                    cursor.execute("UPDATE analyzed_logs SET detection_status = 'False Positive' WHERE experiment_id = ?", (exp_id,))
                else:
                    tn = 1
                    detection_result = "Normal"
                    confusion_matrix_class = "TN"

            # Clean RT
            avg_rt = float(avg_rt) if pd.notna(avg_rt) else None

            # Update Experiment record with trace evidence
            cursor.execute("""
                UPDATE experiments 
                SET tp=?, fp=?, tn=?, fn=?, response_time=?, detection_result=?,
                    expected_detection=?, actual_detection=?, alert_count=?,
                    first_alert_time=?, last_alert_time=?, confusion_matrix_class=?
                WHERE experiment_id=?
            """, (tp, fp, tn, fn, avg_rt, detection_result,
                  expected_detection, actual_detection, alerts_count,
                  first_alert_time, last_alert_time, confusion_matrix_class,
                  exp_id))
            
        self.db.get_connection().commit()
        logger.info("Experiment-level evaluation complete. Database updated.")

    def calculate_metrics(self) -> dict:
        """
        Calculate metrics using the Experiment-Level sums from the database.
        """
        query = "SELECT SUM(tp) as tp, SUM(tn) as tn, SUM(fp) as fp, SUM(fn) as fn, AVG(response_time) as avg_rt FROM experiments"
        df = pd.read_sql_query(query, self.db.get_connection())
        
        if df.empty or pd.isna(df['tp'][0]):
            logger.warning("No experiment metrics available.")
            return {}
            
        tp = int(df['tp'][0] or 0)
        tn = int(df['tn'][0] or 0)
        fp = int(df['fp'][0] or 0)
        fn = int(df['fn'][0] or 0)
        avg_rt = float(df['avg_rt'][0] or 0.0)

        accuracy = calculate_accuracy(tp, tn, fp, fn)
        precision = calculate_precision(tp, fp)
        recall = calculate_recall(tp, fn) # Detection Rate
        specificity = calculate_specificity(tn, fp)
        f1_score = calculate_f1_score(precision, recall)
        fpr = calculate_fpr(fp, tn)
        fnr = calculate_fnr(fn, tp)

        # Success Rate: Completed Experiments / Planned Experiments (100)
        # To make it dynamic based on db:
        cursor = self.db.get_connection().cursor()
        cursor.execute("SELECT COUNT(*) FROM experiments WHERE experiment_status = 'COMPLETED'")
        completed_exp = cursor.fetchone()[0]
        # We assume 100 planned experiments.
        success_rate = completed_exp / 100.0 if completed_exp > 0 else 0.0

        # Note: 'Total Alerts' requires querying analyzed_logs
        cursor.execute("SELECT COUNT(*) FROM analyzed_logs")
        total_alerts = cursor.fetchone()[0]

        metrics = {
            "Total Alerts": total_alerts,
            "True Positives (TP)": tp,
            "False Positives (FP)": fp,
            "True Negatives (TN)": tn,
            "False Negatives (FN)": fn,
            "Accuracy": accuracy,
            "Precision": precision,
            "Recall": recall,
            "Specificity": specificity,
            "F1 Score": f1_score,
            "False Positive Rate (FPR)": fpr,
            "False Negative Rate (FNR)": fnr,
            "Detection Rate": recall,
            "Average Response Time": avg_rt,
            "Success Rate": success_rate
        }
        
        self.db.save_evaluation_metrics(metrics)
        logger.info("Experiment-level metrics calculated and saved to database.")
        
        return metrics
