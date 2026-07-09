import sqlite3
from sqlite3 import Error
import logging
from src.config.settings import DB_PATH
from src.core.models import LogEntry, AnalysisResult

logger = logging.getLogger(__name__)

class DatabaseManager:
    def __init__(self, db_file=DB_PATH, clear_data=True):
        self.db_file = db_file
        self.conn = None
        self._create_connection()
        self._create_tables(clear_data)
        if clear_data:
            self._clear_transaction_data()

    def _create_connection(self):
        try:
            self.conn = sqlite3.connect(self.db_file)
            self.conn.execute('pragma journal_mode=wal')
            self.conn.execute('pragma foreign_keys=ON')
        except Error as e:
            logger.error(f"Error connecting to database: {e}")
            raise e

    def _clear_transaction_data(self):
        try:
            cursor = self.conn.cursor()
            cursor.execute("DELETE FROM analyzed_logs")
            cursor.execute("DELETE FROM raw_logs")
            cursor.execute("DELETE FROM evaluation_result")
            self.conn.commit()
        except sqlite3.Error as e:
            logger.error(f"Error clearing transaction data: {e}")

    def _create_tables(self, clear_data=True):
        tables = [
            """
            CREATE TABLE IF NOT EXISTS severity_master (
                severity_name TEXT PRIMARY KEY,
                severity_level INTEGER
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS tool_master (
                tool_name TEXT PRIMARY KEY,
                tool_category TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS target_master (
                target_name TEXT PRIMARY KEY,
                target_type TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS scenario_master (
                scenario_id TEXT PRIMARY KEY,
                attack_category TEXT,
                attack_method TEXT,
                attack_tool TEXT,
                target TEXT,
                target_type TEXT,
                expected_result TEXT,
                expected_detection TEXT,
                FOREIGN KEY(attack_tool) REFERENCES tool_master(tool_name),
                FOREIGN KEY(target) REFERENCES target_master(target_name)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS recommendation_master (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT,
                method TEXT,
                severity TEXT,
                target_type TEXT,
                recommendation_text TEXT,
                FOREIGN KEY(severity) REFERENCES severity_master(severity_name)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS ground_truth (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scenario_id TEXT,
                expected_label TEXT,
                attack_category TEXT,
                attack_method TEXT,
                target TEXT,
                tool TEXT,
                expected_detection TEXT,
                timestamp DATETIME,
                FOREIGN KEY(scenario_id) REFERENCES scenario_master(scenario_id)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS raw_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME,
                generator_id INTEGER,
                signature_id INTEGER,
                signature_rev INTEGER,
                message TEXT,
                classification TEXT,
                priority INTEGER,
                protocol TEXT,
                src_ip TEXT,
                src_port INTEGER,
                dst_ip TEXT,
                dst_port INTEGER,
                raw_log TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS experiments (
                experiment_id TEXT PRIMARY KEY,
                experiment_status TEXT,
                category TEXT,
                method TEXT,
                tool TEXT,
                start_time DATETIME,
                end_time DATETIME,
                response_time REAL,
                detection_result TEXT,
                tp INTEGER DEFAULT 0,
                tn INTEGER DEFAULT 0,
                fp INTEGER DEFAULT 0,
                fn INTEGER DEFAULT 0,
                threat_level TEXT,
                description TEXT,
                recommendation TEXT,
                expected_detection TEXT,
                actual_detection TEXT,
                alert_count INTEGER DEFAULT 0,
                first_alert_time DATETIME,
                last_alert_time DATETIME,
                confusion_matrix_class TEXT,
                -- Attack execution metadata
                attack_command TEXT,
                attack_success INTEGER DEFAULT 0,
                attack_duration REAL DEFAULT 0.0,
                isolated_log_file TEXT
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS analyzed_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                log_id INTEGER,
                scenario_id TEXT,
                experiment_id TEXT,
                category TEXT,
                method TEXT,
                tool TEXT,
                target TEXT,
                target_type TEXT,
                severity TEXT,
                mitigation TEXT,
                src_ip_label TEXT,
                src_location TEXT,
                action TEXT,
                detection_status TEXT,
                response_time REAL,
                FOREIGN KEY (log_id) REFERENCES raw_logs (id),
                FOREIGN KEY (scenario_id) REFERENCES scenario_master (scenario_id),
                FOREIGN KEY (experiment_id) REFERENCES experiments (experiment_id),
                FOREIGN KEY (tool) REFERENCES tool_master (tool_name),
                FOREIGN KEY (target) REFERENCES target_master (target_name),
                FOREIGN KEY (severity) REFERENCES severity_master (severity_name)
            );
            """,
            """
            CREATE TABLE IF NOT EXISTS evaluation_result (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                total_alerts INTEGER,
                tp INTEGER,
                fp INTEGER,
                tn INTEGER,
                fn INTEGER,
                accuracy REAL,
                precision REAL,
                recall REAL,
                specificity REAL,
                f1_score REAL,
                fpr REAL,
                fnr REAL,
                detection_rate REAL,
                avg_response_time REAL,
                evaluated_at DATETIME DEFAULT CURRENT_TIMESTAMP
            );
            """
        ]
        
        try:
            cursor = self.conn.cursor()
            if clear_data:
                # Drop tables to recreate with new schema cleanly for the rewrite
                cursor.execute("PRAGMA foreign_keys = OFF;")
                drop_tables = ["analyzed_logs", "raw_logs", "ground_truth", "recommendation_master", 
                               "scenario_master", "target_master", "tool_master", "severity_master", "evaluation_result", "experiments"]
                for t in drop_tables:
                    cursor.execute(f"DROP TABLE IF EXISTS {t};")
                cursor.execute("PRAGMA foreign_keys = ON;")

            for table_sql in tables:
                cursor.execute(table_sql)
                
            # Safe schema migration — tambah kolom baru tanpa drop table
            new_columns = [
                "expected_detection TEXT",
                "actual_detection TEXT",
                "alert_count INTEGER DEFAULT 0",
                "first_alert_time DATETIME",
                "last_alert_time DATETIME",
                "confusion_matrix_class TEXT",
                # Attack execution metadata (dari AttackExecutor.run_attack)
                "attack_command TEXT",
                "attack_success INTEGER DEFAULT 0",
                "attack_duration REAL DEFAULT 0.0",
                "isolated_log_file TEXT",
            ]
            
            for col in new_columns:
                try:
                    cursor.execute(f"ALTER TABLE experiments ADD COLUMN {col}")
                except sqlite3.OperationalError:
                    pass # Column already exists
                    
            self.conn.commit()
        except sqlite3.Error as e:
            logger.error(f"Error creating tables: {e}")

    def get_connection(self):
        if not self.conn:
            self._create_connection()
        return self.conn

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None

    def insert_raw_log(self, log_entry: LogEntry) -> int:
        sql = '''INSERT INTO raw_logs(timestamp, generator_id, signature_id, signature_rev, message, classification, priority, protocol, src_ip, src_port, dst_ip, dst_port, raw_log)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)'''
        try:
            cursor = self.conn.cursor()
            cursor.execute(sql, (
                log_entry.timestamp, log_entry.generator_id, log_entry.signature_id,
                log_entry.signature_rev, log_entry.message, log_entry.classification,
                log_entry.priority, log_entry.protocol, log_entry.src_ip,
                log_entry.src_port, log_entry.dst_ip, log_entry.dst_port,
                log_entry.raw_log
            ))
            self.conn.commit()
            return cursor.lastrowid
        except Error as e:
            logger.error(f"Failed to insert raw log: {e}")
            return -1

    def insert_analysis_result(self, result: AnalysisResult) -> int:
        # Before inserting to analyzed_logs, we ensure referential integrity by auto-populating masters if they don't exist
        # This addresses the open question: we will auto-populate to make it easier to run.
        self._ensure_master_exists("tool_master", "tool_name", result.tool)
        self._ensure_master_exists("target_master", "target_name", result.target, extra_col="target_type", extra_val=result.target_type)
        self._ensure_master_exists("severity_master", "severity_name", result.severity)
        if result.scenario_id != "Unknown":
            self._ensure_master_exists("scenario_master", "scenario_id", result.scenario_id)

        sql = '''INSERT INTO analyzed_logs(log_id, scenario_id, experiment_id, category, method, tool, target, target_type, severity, mitigation, src_ip_label, src_location, action, detection_status, response_time)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
        try:
            cursor = self.conn.cursor()
            # If the log object doesn't have experiment_id natively, we inject it via scenario_id for backward compatibility, 
            # or better, the analyzer needs to pass experiment_id if available.
            # For now, let's map scenario_id to experiment_id since they are roughly 1:1 in this new architecture, 
            # but ideally the calling code will pass it. 
            # Actually, the requirement says "Store Experiment_ID everywhere... Logs".
            # So AnalysisResult needs experiment_id.
            exp_id = getattr(result, 'experiment_id', None)
            
            cursor.execute(sql, (
                result.log_id, result.scenario_id if result.scenario_id != "Unknown" else None, exp_id,
                result.category, result.method, result.tool,
                result.target, result.target_type, result.severity, result.mitigation,
                result.src_ip_label, result.src_location, result.action, result.detection_status, result.response_time
            ))
            self.conn.commit()
            return cursor.lastrowid
        except Error as e:
            logger.error(f"Failed to insert analysis result: {e}")
            return -1

    def _ensure_master_exists(self, table: str, pk_col: str, pk_val: str, extra_col: str = None, extra_val: str = None):
        if not pk_val:
            return
        
        cursor = self.conn.cursor()
        cursor.execute(f"SELECT 1 FROM {table} WHERE {pk_col} = ?", (pk_val,))
        if not cursor.fetchone():
            try:
                if extra_col:
                    cursor.execute(f"INSERT INTO {table} ({pk_col}, {extra_col}) VALUES (?, ?)", (pk_val, extra_val))
                else:
                    cursor.execute(f"INSERT INTO {table} ({pk_col}) VALUES (?)", (pk_val,))
                self.conn.commit()
            except Error as e:
                pass # Ignore if it failed due to concurrency or existing

    def save_evaluation_metrics(self, metrics: dict):
        sql = '''INSERT INTO evaluation_result(total_alerts, tp, fp, tn, fn, accuracy, precision, recall, specificity, f1_score, fpr, fnr, detection_rate, avg_response_time)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
        try:
            cursor = self.conn.cursor()
            cursor.execute(sql, (
                metrics.get("Total Alerts", 0),
                metrics.get("True Positives (TP)", 0),
                metrics.get("False Positives (FP)", 0),
                metrics.get("True Negatives (TN)", 0),
                metrics.get("False Negatives (FN)", 0),
                metrics.get("Accuracy", 0.0),
                metrics.get("Precision", 0.0),
                metrics.get("Recall", 0.0),
                metrics.get("Specificity", 0.0),
                metrics.get("F1 Score", 0.0),
                metrics.get("False Positive Rate (FPR)", 0.0),
                metrics.get("False Negative Rate (FNR)", 0.0),
                metrics.get("Detection Rate", 0.0),
                metrics.get("Average Response Time", 0.0)
            ))
            self.conn.commit()
        except Error as e:
            logger.error(f"Failed to save metrics: {e}")

    def upsert_experiment(self, exp_data: dict):
        """Insert or Update an experiment record in the experiments table."""
        cursor = self.conn.cursor()
        
        # Check if exists
        exp_id = exp_data.get('experiment_id') or exp_data.get('Experiment_ID')
        cursor.execute("SELECT 1 FROM experiments WHERE experiment_id = ?", (exp_id,))
        exists = cursor.fetchone()
        
        # Remove uppercase Experiment_ID if it exists to avoid inserting both
        if 'Experiment_ID' in exp_data:
            exp_data['experiment_id'] = exp_data.pop('Experiment_ID')
            
        if exists:
            # Update fields dynamically
            set_clause = ", ".join([f"{k} = ?" for k in exp_data.keys() if k != 'experiment_id'])
            values = [exp_data[k] for k in exp_data.keys() if k != 'experiment_id']
            values.append(exp_id)
            
            sql = f"UPDATE experiments SET {set_clause} WHERE experiment_id = ?"
            cursor.execute(sql, values)
        else:
            cols = ", ".join(exp_data.keys())
            placeholders = ", ".join(["?"] * len(exp_data))
            sql = f"INSERT INTO experiments ({cols}) VALUES ({placeholders})"
            cursor.execute(sql, list(exp_data.values()))
            
        self.conn.commit()

    def get_experiment(self, experiment_id: str) -> dict:
        cursor = self.conn.cursor()
        cursor.execute("SELECT * FROM experiments WHERE experiment_id = ?", (experiment_id,))
        row = cursor.fetchone()
        if row:
            columns = [desc[0] for desc in cursor.description]
            return dict(zip(columns, row))
        return None
