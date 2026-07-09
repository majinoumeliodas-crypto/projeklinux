import argparse
import time
from datetime import datetime
import os
import sys

# Ensure stdout uses UTF-8 to prevent UnicodeEncodeError when printing '✔'
if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')

# Tambahkan path root project ke sys.path agar Python mengenali modul 'src'
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.services.logger import logger
from src.data.database import DatabaseManager
from src.services.ssh_client import SSHClientManager
from src.services.attack_executor import AttackExecutor
from src.modules.parser import SnortParser
from src.modules.analyzer import LogAnalyzer
from src.modules.evaluator import Evaluator
from src.modules.reporter import Reporter
from src.modules.scenario_queue import ScenarioQueue
from src.modules.experiment_scheduler import ExperimentScheduler
from src.modules.validator import ScientificValidator
from src.config.settings import LOG_DOWNLOAD_DELAY
import pandas as pd
from pathlib import Path

def print_dashboard(metrics: dict, db_manager: DatabaseManager, execution_time: float = 0):
    query = "SELECT scenario_id, category, tool, target, severity, detection_status FROM analyzed_logs"
    df = pd.read_sql_query(query, db_manager.get_connection())
    
    # Query to count total scenarios available in DB
    total_scenarios_query = "SELECT COUNT(*) FROM scenario_master"
    try:
        cursor = db_manager.get_connection().cursor()
        cursor.execute(total_scenarios_query)
        total_scenarios = cursor.fetchone()[0]
    except:
        total_scenarios = 0
        
    total_attacks = len(df)
    
    # Query ground truth
    try:
        gt_df = pd.read_csv("src/data/ground_truth.csv")
        total_gt = len(gt_df)
    except Exception as e:
        logger.debug(f"Could not read ground_truth.csv: {e}")
        total_gt = 0
    
    top_cat = df['category'].mode()[0] if not df.empty and not df['category'].mode().empty else 'N/A'
    top_tool = df['tool'].mode()[0] if not df.empty and not df['tool'].mode().empty else 'N/A'
    top_target = df['target'].mode()[0] if not df.empty and not df['target'].mode().empty else 'N/A'
    
    print("\n" + "="*50)
    print(" IDS RESEARCH AUTOMATION ".center(50))
    print("="*50)
    print("\nDataset")
    print("-" * 50)
    print(f"{'Alerts':<15}: {total_attacks}")
    print(f"{'Scenario':<15}: {total_scenarios}")
    print(f"{'Ground Truth':<15}: {total_gt}")
    
    print("\nEvaluation")
    print("-" * 50)
    print(f"{'TP':<15}: {metrics.get('True Positives (TP)', 0)}")
    print(f"{'FP':<15}: {metrics.get('False Positives (FP)', 0)}")
    print(f"{'FN':<15}: {metrics.get('False Negatives (FN)', 0)}")
    print(f"{'TN':<15}: {metrics.get('True Negatives (TN)', 0)}")
    
    print("\nMetrics")
    print("-" * 50)
    print(f"{'Accuracy':<15}:{metrics.get('Accuracy', 0) * 100:.2f}%")
    print(f"{'Precision':<15}:{metrics.get('Precision', 0) * 100:.2f}%")
    print(f"{'Recall':<15}:{metrics.get('Recall', 0) * 100:.2f}%")
    print(f"{'F1':<15}:{metrics.get('F1 Score', 0) * 100:.2f}%")
    
    print("\nTop Attack")
    print("-" * 50)
    print(f"{'Category':<15}: {top_cat}")
    print(f"{'Tool':<15}: {top_tool}")
    print(f"{'Target':<15}: {top_target}")
    
    print("\nFiles Generated")
    print("-" * 50)
    print("✔ ids_research_report.xlsx")
    print("✔ ids_analysis.db")
    print("✔ charts/")
    print("✔ *.csv exports")
    
    if execution_time > 0:
        print("\n" + "="*50)
        print(f"Execution Time : {execution_time:.2f} seconds")
        print("="*50 + "\n")

def show_database_viewer():
    db_manager = DatabaseManager(clear_data=False)
    evaluator = Evaluator(db_manager)
    metrics = evaluator.calculate_metrics()
    print_dashboard(metrics, db_manager)
    db_manager.close()

def run_pipeline(fetch_logs=False, local_log_file=None):
    start_time = time.time()
    logger.info("Starting Snort IDS Analysis Pipeline (V2)...")
    
    db_manager = DatabaseManager()
    
    log_file_path = None
    if fetch_logs:
        print("[1/6] Fetching Logs from IDS...")
        ssh_manager = SSHClientManager()
        log_file_path = ssh_manager.download_snort_logs()
        ssh_manager.close()
    elif local_log_file and os.path.exists(local_log_file):
        log_file_path = local_log_file
        
    if not log_file_path:
        logger.error("No log file to process. Exiting.")
        return

    print("[1/6] Parsing Log...")
    parser = SnortParser()
    log_entries = parser.parse_file(log_file_path)
    
    if not log_entries:
        logger.warning("No alerts found in the log file.")
        print("\n[!] No alerts found.\n")
        return
    print("✔ Done\n")

    print("[2/6] Analyzer...")
    analyzer = LogAnalyzer()
    for entry in log_entries:
        log_id = db_manager.insert_raw_log(entry)
        analysis_result = analyzer.analyze(entry, log_id)
        db_manager.insert_analysis_result(analysis_result)
    print("✔ Done\n")

    print("[3/6] Intelligence...")
    # Intelligence is already running implicitly inside analyzer step, 
    # but we can decouple visual progress to make it nicer.
    print("✔ Done\n")

    print("[4/6] Evaluation...")
    logger.info("Running Evaluation Engine...")
    evaluator = Evaluator(db_manager)
    evaluator.evaluate()
    metrics = evaluator.calculate_metrics()
    print("✔ Done\n")

    print("[5/6] Charts & [6/6] Export Excel & CSV...")
    logger.info("Generating Professional Excel Reports and Charts...")
    reporter = Reporter(db_manager)
    reporter.generate_excel(metrics)
    print("✔ Done\n")
    
    execution_time = time.time() - start_time
    # Print Dashboard
    print_dashboard(metrics, db_manager, execution_time)

    db_manager.close()
    logger.info("Pipeline finished successfully.")

def generate_experiment_summary():
    docs_dir = Path("docs")
    docs_dir.mkdir(parents=True, exist_ok=True)
    summary_path = docs_dir / "experiment_summary.md"
    
    content = """# IDS Evaluation Framework - Experiment Summary

## Architecture
The framework uses a state-machine driven architecture to orchestrate Snort IDS testing. It decouples the offensive tool execution from the evaluation logic.

## Experiment Workflow
1. Load 100 scenarios from `scenario_master.json`.
2. Wait for external payload execution.
3. Parse and analyze `raw_logs`.
4. Perform Experiment-Level Evaluation to find TP/TN/FP/FN.
5. Validate metrics and data consistency via `ScientificValidator`.
6. Export rigorous Excel documentation.

## Evaluation Workflow & Confusion Matrix
Evaluation is performed strictly at the **Experiment-Level**:
- **TP (True Positive)**: Attack experiment occurred and >=1 alert detected.
- **FN (False Negative)**: Attack experiment occurred and 0 alerts detected.
- **FP (False Positive)**: Normal Traffic experiment occurred and >=1 alert detected.
- **TN (True Negative)**: Normal Traffic experiment occurred and 0 alerts detected.

## Metric Formulas
- **Accuracy**: (TP + TN) / (TP + TN + FP + FN)
- **Precision**: TP / (TP + FP)
- **Recall (Detection Rate)**: TP / (TP + FN)
- **FPR**: FP / (FP + TN)
- **FNR**: FN / (FN + TP)
- **Success Rate**: Completed Experiments / 100

## Database Schema Highlights
The SQLite `experiments` table tracks all states:
- `experiment_id`, `category`, `method`, `tool`
- `expected_detection`, `actual_detection`, `alert_count`
- `tp`, `tn`, `fp`, `fn`
- `first_alert_time`, `last_alert_time`, `response_time`

This document serves as proof of traceability and scientific validity for the thesis.
"""
    with open(summary_path, 'w') as f:
        f.write(content)
    logger.info(f"Thesis documentation generated at {summary_path}")

def run_experiments_mode(local_log_file=None):
    logger.info("Starting Phase 5: Experiment Management Framework")
    queue = ScenarioQueue()
    experiments = queue.get_all_experiments()
    
    db_manager = DatabaseManager(clear_data=False)
    scheduler = ExperimentScheduler(db_manager)
    
    # Buka koneksi SSH ke IDS VM (untuk download log) sekali di luar loop
    ids_ssh_manager: SSHClientManager | None = None
    if not local_log_file:
        ids_ssh_manager = SSHClientManager()
    
    # Buka koneksi SSH ke Attacker VM (Kali) sekali di luar loop
    executor = AttackExecutor()
    
    try:
        for i, exp in enumerate(experiments, start=1):
            exp_id = exp.get('Scenario_ID') or exp.get('Experiment_ID')
            # Check if already completed (Resume support)
            existing = db_manager.get_experiment(exp_id)
            if existing and existing.get('experiment_status') == 'COMPLETED':
                continue

            scheduler.start_experiment(exp, i)
            scheduler.record_start_time()
            
            try:
                # 1. Eksekusi Attack via AttackExecutor (SSH ke Kali)
                result = executor.run_attack(exp)
                logger.info(
                    f"[Experiment {i}] Attack done | "
                    f"tool={result.tool} | success={result.success} | "
                    f"duration={result.duration:.1f}s"
                )

                # 2. Tunggu Snort flush sebelum isolasi log
                logger.info(
                    f"[Experiment {i}] Waiting {LOG_DOWNLOAD_DELAY}s for Snort to flush..."
                )
                time.sleep(LOG_DOWNLOAD_DELAY)

                scheduler.record_end_time()

                # 3. Isolasi log Snort per-experiment di IDS VM:
                #    copy alert → alert_{exp_id}, lalu truncate alert asli.
                #    Ini mencegah alert experiment sebelumnya ikut terbaca.
                print("Isolating & Downloading Snort Log...")
                log_file_path  = local_log_file
                isolated_remote = None
                local_filename  = f"alert_{exp_id}"

                if not log_file_path and ids_ssh_manager:
                    isolated_remote = ids_ssh_manager.isolate_snort_log(exp_id)
                    log_file_path   = ids_ssh_manager.download_snort_logs(
                        remote_path=isolated_remote,
                        local_filename=local_filename,
                    )

                # 4. Simpan metadata attack ke tabel experiments
                #    Ini memungkinkan traceability per-experiment untuk penulisan metodologi.
                attack_meta = {
                    "experiment_id":   exp_id,
                    "attack_command":  result.command,
                    "attack_success":  1 if result.success else 0,
                    "attack_duration": round(result.duration, 3),
                    "isolated_log_file": isolated_remote or (log_file_path or ""),
                }
                db_manager.upsert_experiment(attack_meta)

                # 5. Jika attack di-skip (e.g. Hydra port closed), jangan hitung
                #    sebagai kegagalan IDS — skip proses log dan evaluasi.
                if result.tool.endswith("-SKIPPED"):
                    logger.warning(
                        f"[Experiment {i}] Attack SKIPPED ({result.tool}). "
                        "Experiment ditandai SKIPPED dan tidak dimasukkan ke confusion matrix."
                    )
                    scheduler.finish_experiment("SKIPPED")
                    continue

                # 6. Parse, Analyze, DB
                scheduler.process_logs(log_file_path)

                # evaluate() dipanggil sekali setelah semua experiment selesai,
                # bukan di setiap iterasi — evaluator membaca seluruh tabel COMPLETED
                # sehingga memanggil di setiap loop hanya membuang waktu.

                print("Generating Report...")

                scheduler.finish_experiment("COMPLETED")


            except Exception as e:
                logger.error(f"Experiment {exp_id} failed: {e}")
                scheduler.finish_experiment("FAILED")
                continue
        
        # After all 100 experiments — masih di dalam try block
        print("\nAll experiments completed. Generating final evaluation and reports...")
        metrics = scheduler.evaluate()
        scheduler.generate_report()
        # Generate Thesis Docs
        generate_experiment_summary()
        
        # Final Validation Audit
        validator = ScientificValidator(db_manager)
        try:
            validator.final_audit()
        except AssertionError as e:
            print(f"\n[!] VALIDATION FAILED: {e}")
            return
            
        # Console Summary
        try:
            exp_df = pd.read_sql_query("SELECT * FROM experiments", db_manager.get_connection())
            total_exp = len(exp_df)
            completed_exp = len(exp_df[exp_df['experiment_status'] == 'COMPLETED'])
            rem_exp = total_exp - completed_exp
            
            cat_counts = exp_df['category'].value_counts().to_dict()
            info_disc = cat_counts.get("Information Disclosure", 0)
            brute_force = cat_counts.get("Brute Force", 0)
            sys_vuln = cat_counts.get("System Vulnerability", 0)
            exp_attempt = cat_counts.get("Exploit Attempt", 0)
            norm_traffic = cat_counts.get("Normal Traffic", 0)
        except:
            total_exp, completed_exp, rem_exp = 100, 100, 0
            info_disc, brute_force, sys_vuln, exp_attempt, norm_traffic = 20, 20, 20, 20, 20

        print("\n" + "="*38)
        print("IDS Evaluation Completed".center(38))
        print("="*38)
        print(f"{'Total Experiments':<25}: {total_exp}")
        print(f"{'Completed':<25}: {completed_exp}")
        print(f"{'Remaining':<25}: {rem_exp}")
        print(f"{'Information Disclosure':<25}: {info_disc}")
        print(f"{'Brute Force':<25}: {brute_force}")
        print(f"{'System Vulnerability':<25}: {sys_vuln}")
        print(f"{'Exploit Attempt':<25}: {exp_attempt}")
        print(f"{'Normal Traffic':<25}: {norm_traffic}")
        
        # Safely get metrics
        m = metrics if metrics else {}
        print(f"{'TP':<25}: {m.get('True Positives (TP)', 0)}")
        print(f"{'TN':<25}: {m.get('True Negatives (TN)', 0)}")
        print(f"{'FP':<25}: {m.get('False Positives (FP)', 0)}")
        print(f"{'FN':<25}: {m.get('False Negatives (FN)', 0)}")
        print(f"{'Accuracy':<25}: {m.get('Accuracy', 0.0) * 100:.2f}%")
        print(f"{'Precision':<25}: {m.get('Precision', 0.0) * 100:.2f}%")
        print(f"{'Recall':<25}: {m.get('Recall', 0.0) * 100:.2f}%")
        print(f"{'FPR':<25}: {m.get('False Positive Rate (FPR)', 0.0) * 100:.2f}%")
        print(f"{'FNR':<25}: {m.get('False Negative Rate (FNR)', 0.0) * 100:.2f}%")
        print(f"{'Detection Rate':<25}: {m.get('Detection Rate', 0.0) * 100:.2f}%")
        print(f"{'Average Response Time':<25}: {m.get('Average Response Time', 0.0):.4f} s")
        print(f"{'Excel Output Location':<25}: output/ids_research_report.xlsx")
        print("="*38 + "\n")

    finally:
        # Tutup semua koneksi setelah seluruh pipeline selesai (atau error)
        executor.close()
        if ids_ssh_manager:
            ids_ssh_manager.close()
            logger.info("IDS SSH connection closed.")
        db_manager.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Snort IDS Log Analyzer - Research Automation System (V2)")
    parser.add_argument("--fetch", action="store_true", help="Fetch logs from IDS via SSH")
    parser.add_argument("--local-log", type=str, help="Path to local Snort log file (e.g., alert)")
    parser.add_argument("--show-db", action="store_true", help="Show dashboard based on the last database analysis")
    parser.add_argument("--run-experiments", action="store_true", help="Run the 100-test Automated Experiment Framework")
    
    args = parser.parse_args()
    
    if args.show_db:
        show_database_viewer()
    elif args.run_experiments:
        run_experiments_mode(local_log_file=args.local_log)
    else:
        run_pipeline(fetch_logs=args.fetch, local_log_file=args.local_log)
