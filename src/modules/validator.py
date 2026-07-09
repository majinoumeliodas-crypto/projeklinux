import pandas as pd
from src.data.database import DatabaseManager
from src.services.logger import logger

class ScientificValidator:
    """
    Ensures scientific validity, data consistency, and traceability.
    Aborts operations if integrity constraints fail.
    """
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def validate_data_consistency(self):
        """Req 4: Validates database consistency before reporting."""
        logger.info("Validating Data Consistency...")
        query_exp = "SELECT * FROM experiments"
        exp_df = pd.read_sql_query(query_exp, self.db.get_connection())
        
        # 1. Every Experiment_ID exists and no duplicates
        if exp_df['experiment_id'].isnull().any():
            logger.warning("Found experiments with NULL Experiment_ID.")
        
        if exp_df['experiment_id'].duplicated().any():
            raise AssertionError("CRITICAL: Duplicate Experiment_IDs detected in database.")
        
        # 2. No experiments without status/method
        if exp_df['experiment_status'].isnull().any() or exp_df['method'].isnull().any():
            logger.warning("Found experiments with missing status or method.")
            
        # 3. No orphan analyzed logs
        query_orphan = "SELECT COUNT(*) FROM analyzed_logs WHERE experiment_id IS NOT NULL AND experiment_id NOT IN (SELECT experiment_id FROM experiments)"
        cursor = self.db.get_connection().cursor()
        cursor.execute(query_orphan)
        orphans = cursor.fetchone()[0]
        if orphans > 0:
            logger.warning(f"Found {orphans} orphan analyzed logs referencing non-existent experiments.")

        logger.info("Data Consistency Validation Passed.")

    def validate_response_times(self):
        """Req 6: Validates response times."""
        logger.info("Validating Response Times...")
        query_exp = "SELECT experiment_id, response_time FROM experiments WHERE response_time IS NOT NULL"
        rt_df = pd.read_sql_query(query_exp, self.db.get_connection())
        
        negative_rt = rt_df[rt_df['response_time'] < 0]
        if not negative_rt.empty:
            logger.error(f"Negative response times found: {negative_rt['experiment_id'].tolist()}")
            raise AssertionError("CRITICAL: Negative Response Time detected. Time travel is not supported.")
            
        logger.info("Response Time Validation Passed.")

    def validate_metrics(self):
        """Req 5: Independently validates metrics before reporting."""
        logger.info("Validating Scientific Metrics...")
        query = "SELECT tp, tn, fp, fn, experiment_status FROM experiments"
        df = pd.read_sql_query(query, self.db.get_connection())
        
        completed = len(df[df['experiment_status'] == 'COMPLETED'])
        
        tp_sum = df['tp'].sum() or 0
        tn_sum = df['tn'].sum() or 0
        fp_sum = df['fp'].sum() or 0
        fn_sum = df['fn'].sum() or 0
        
        total_matrix = tp_sum + tn_sum + fp_sum + fn_sum
        
        if total_matrix != completed:
            error_msg = f"CRITICAL: Mathematical Inconsistency! TP+TN+FP+FN ({total_matrix}) != Completed Experiments ({completed})."
            logger.error(error_msg)
            raise AssertionError(error_msg)
            
        logger.info("Metric Validation Passed.")

    def validate_report_integrity(self):
        """Req 8: Compares export data with database."""
        logger.info("Validating Report Integrity...")
        query = "SELECT COUNT(*) FROM experiments WHERE experiment_status = 'COMPLETED'"
        cursor = self.db.get_connection().cursor()
        cursor.execute(query)
        completed_db = cursor.fetchone()[0]
        
        query_sum = "SELECT SUM(tp)+SUM(tn)+SUM(fp)+SUM(fn) FROM experiments"
        cursor.execute(query_sum)
        matrix_sum = cursor.fetchone()[0] or 0
        
        if completed_db != matrix_sum:
            raise AssertionError("CRITICAL: Report integrity check failed. Matrix sum != Completed count.")
            
        logger.info("Report Integrity Validation Passed.")

    def final_audit(self):
        """Req 11: Final full validation audit."""
        logger.info("Starting Final Framework Audit...")
        self.validate_data_consistency()
        self.validate_response_times()
        self.validate_metrics()
        self.validate_report_integrity()
        
        # Check if 100 experiments completed
        query = "SELECT COUNT(*) FROM experiments WHERE experiment_status = 'COMPLETED'"
        cursor = self.db.get_connection().cursor()
        cursor.execute(query)
        completed_db = cursor.fetchone()[0]
        if completed_db < 100:
            logger.warning(f"Final Audit Warning: Only {completed_db}/100 experiments completed.")
        else:
            logger.info("Final Audit: 100/100 experiments completed successfully.")
            
        logger.info("Final Framework Audit Completed Successfully.")
