import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from pathlib import Path
from src.data.database import DatabaseManager
from src.config.settings import OUTPUT_DIR
from src.services.logger import logger
from openpyxl.styles import Font, PatternFill, Border, Side, Alignment
from openpyxl.utils import get_column_letter
from openpyxl.drawing.image import Image
import os
import matplotlib
matplotlib.use('Agg')
from src.modules.validator import ScientificValidator

class Reporter:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.output_dir = OUTPUT_DIR
        self.charts_dir = self.output_dir / 'charts'
        self.charts_dir.mkdir(parents=True, exist_ok=True)
        plt.style.use('ggplot')
        sns.set_theme(style="whitegrid")

    def get_full_data(self) -> pd.DataFrame:
        query = """
        SELECT a.id, e.experiment_id, r.timestamp, a.category, a.method, a.tool, r.src_ip, 
               a.src_location, r.dst_ip, a.target_type, a.severity, a.action, r.src_port, 
               r.message, a.mitigation, a.detection_status, a.response_time, e.experiment_status
        FROM analyzed_logs a
        JOIN raw_logs r ON a.log_id = r.id
        LEFT JOIN experiments e ON a.experiment_id = e.experiment_id
        """
        return pd.read_sql_query(query, self.db.get_connection())

    def generate_charts(self, df: pd.DataFrame):
        if df.empty:
            return

        charts = []
        
        # 1. Attack Category Bar Chart
        plt.figure(figsize=(10, 6))
        cat_counts = df['category'].value_counts()
        sns.barplot(x=cat_counts.values, y=cat_counts.index, hue=cat_counts.index, legend=False, palette="viridis")
        plt.title('Attack Category Distribution')
        plt.tight_layout()
        p1 = self.charts_dir / 'attack_category.png'
        plt.savefig(p1)
        plt.close()
        charts.append(p1)

        # 2. Severity Pie Chart
        plt.figure(figsize=(8, 8))
        sev_counts = df['severity'].value_counts()
        colors = {'Critical': 'darkred', 'High': 'red', 'Medium': 'orange', 'Low': 'green', 'Info': 'blue', 'Normal': 'lightgreen'}
        pie_colors = [colors.get(x, 'gray') for x in sev_counts.index]
        plt.pie(sev_counts.values, labels=sev_counts.index, autopct='%1.1f%%', colors=pie_colors, startangle=140)
        plt.title('Severity Distribution')
        plt.tight_layout()
        p2 = self.charts_dir / 'severity_pie.png'
        plt.savefig(p2)
        plt.close()
        charts.append(p2)

        # 3. Tool Usage Bar Chart
        plt.figure(figsize=(10, 6))
        tool_counts = df['tool'].value_counts()
        sns.barplot(x=tool_counts.values, y=tool_counts.index, hue=tool_counts.index, legend=False, palette="magma")
        plt.title('Top Attack Tools Identified')
        plt.tight_layout()
        p3 = self.charts_dir / 'tool_usage.png'
        plt.savefig(p3)
        plt.close()
        charts.append(p3)

        # 4. Target Distribution Pie Chart
        plt.figure(figsize=(8, 8))
        target_counts = df['target_type'].value_counts()
        plt.pie(target_counts.values, labels=target_counts.index, autopct='%1.1f%%', startangle=140)
        plt.title('Target Type Distribution')
        plt.tight_layout()
        p4 = self.charts_dir / 'target_distribution.png'
        plt.savefig(p4)
        plt.close()
        charts.append(p4)

        # 5. Protocol Distribution
        plt.figure(figsize=(8, 8))
        proto_counts = df['protocol'].value_counts()
        plt.pie(proto_counts.values, labels=proto_counts.index, autopct='%1.1f%%', startangle=140)
        plt.title('Protocol Distribution')
        plt.tight_layout()
        p5 = self.charts_dir / 'protocol_distribution.png'
        plt.savefig(p5)
        plt.close()
        charts.append(p5)

        # 6. Attack Timeline
        try:
            plt.figure(figsize=(12, 6))
            df['timestamp'] = pd.to_datetime(df['timestamp'])
            timeline = df.set_index('timestamp').resample('1min').size()
            timeline.plot(kind='line', color='blue', marker='o')
            plt.title('Attack Timeline (Alerts per Minute)')
            plt.xlabel('Time')
            plt.ylabel('Number of Alerts')
            plt.tight_layout()
            p6 = self.charts_dir / 'attack_timeline.png'
            plt.savefig(p6)
            plt.close()
            charts.append(p6)
        except Exception:
            pass

        # 7. TP FP FN TN Comparison
        plt.figure(figsize=(8, 6))
        det_counts = df['detection_status'].value_counts()
        sns.barplot(x=det_counts.index, y=det_counts.values, hue=det_counts.index, legend=False, palette="Set2")
        plt.title('Detection Status Comparison')
        plt.tight_layout()
        p7 = self.charts_dir / 'detection_comparison.png'
        plt.savefig(p7)
        plt.close()
        charts.append(p7)
        
        return charts

    def _style_excel_sheet(self, worksheet, df, sheet_name):
        """Applies professional styling: auto-width, bold headers, freeze pane, filters, colors."""
        header_fill = PatternFill(start_color="1F4E78", end_color="1F4E78", fill_type="solid") # Dark Blue
        header_font = Font(color="FFFFFF", bold=True)
        thin_border = Border(left=Side(style='thin'), right=Side(style='thin'), top=Side(style='thin'), bottom=Side(style='thin'))
        center_aligned = Alignment(horizontal='center', vertical='center')

        alt_fill = PatternFill(start_color="F2F2F2", end_color="F2F2F2", fill_type="solid") # Light gray

        worksheet.freeze_panes = 'A2'
        
        if not df.empty and sheet_name != 'Summary' and sheet_name != 'Charts' and sheet_name != 'Metrics':
            worksheet.auto_filter.ref = worksheet.dimensions

        # Header styling
        for col_idx in range(1, len(df.columns) + 1):
            cell = worksheet.cell(row=1, column=col_idx)
            cell.fill = header_fill
            cell.font = header_font
            cell.border = thin_border
            cell.alignment = center_aligned

        # Data styling & Conditional Formatting
        severity_col_idx = -1
        if 'severity' in df.columns:
            severity_col_idx = df.columns.get_loc('severity') + 1
        elif 'Threat Level' in df.columns:
            severity_col_idx = df.columns.get_loc('Threat Level') + 1

        for r_idx, row in enumerate(worksheet.iter_rows(min_row=2, max_col=len(df.columns), max_row=len(df) + 1), start=2):
            for c_idx, cell in enumerate(row, start=1):
                cell.border = thin_border
                # Alternating colors
                if r_idx % 2 == 0:
                    cell.fill = alt_fill
                
                # Conditional Formatting for Severity
                if c_idx == severity_col_idx:
                    val = str(cell.value).lower()
                    if 'high' in val or 'critical' in val:
                        cell.fill = PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid")
                        cell.font = Font(color="9C0006")
                    elif 'medium' in val:
                        cell.fill = PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid")
                        cell.font = Font(color="9C6500")
                    elif 'low' in val or 'info' in val:
                        cell.fill = PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid")
                        cell.font = Font(color="006100")

        # Auto width
        for idx, col in enumerate(worksheet.columns, 1):
            max_length = 0
            column_letter = get_column_letter(idx)
            for cell in col:
                try:
                    if len(str(cell.value)) > max_length:
                        max_length = len(str(cell.value))
                except:
                    pass
            adjusted_width = min(max_length + 2, 60)
            worksheet.column_dimensions[column_letter].width = adjusted_width

    def generate_excel(self, metrics: dict, filename="ids_research_report.xlsx"):
        # Req 4, 5, 6, 8: Validate before generation
        validator = ScientificValidator(self.db)
        validator.validate_data_consistency()
        validator.validate_response_times()
        validator.validate_metrics()
        validator.validate_report_integrity()

        df = self.get_full_data()
        path = self.output_dir / filename
        
        from src.config.settings import PROJECT_NAME, THESIS_TITLE, HYPERVISOR, IDS_PLATFORM, SNORT_VERSION, RULE_VERSION, TARGET_VM, ATTACKER_VM
        import sys
        import platform
        
        with pd.ExcelWriter(path, engine='openpyxl') as writer:
            # Worksheet 1: IDS Log
            if not df.empty:
                ids_log_df = df.copy()
                ids_log_df['Attack Type'] = ids_log_df['category'] + ' - ' + ids_log_df['method']
                ids_log_df = ids_log_df.rename(columns={
                    'id': 'No',
                    'experiment_id': 'Experiment_ID',
                    'timestamp': 'Date',
                    'category': 'Type',
                    'src_ip': 'Src Address',
                    'src_location': 'Src IP Location',
                    'dst_ip': 'Dst Address',
                    'target_type': 'Dst IP Location',
                    'severity': 'Threat Level',
                    'action': 'Action',
                    'src_port': 'Src Port',
                    'message': 'Description',
                    'method': 'Method',
                    'mitigation': 'Recommendation',
                    'detection_status': 'Detection Result',
                    'response_time': 'Response Time',
                    'experiment_status': 'Experiment Status'
                })
                cols = ['No', 'Experiment_ID', 'Date', 'Type', 'Attack Type', 'Method', 'Tool', 'Src Address', 'Src IP Location', 'Dst Address', 'Dst IP Location', 'Threat Level', 'Action', 'Src Port', 'Description', 'Recommendation', 'Detection Result', 'Response Time', 'Experiment Status']
                ids_log_df = ids_log_df[[c for c in cols if c in ids_log_df.columns]]
                ids_log_df.to_excel(writer, sheet_name='IDS Log', index=False)
                self._style_excel_sheet(writer.sheets['IDS Log'], ids_log_df, 'IDS Log')
            else:
                pd.DataFrame().to_excel(writer, sheet_name='IDS Log', index=False)
            
            # Worksheet 2: Evaluation Details (Req 3)
            try:
                # Load master scenarios to enforce exact 1..100 order
                import json
                from src.config.settings import SCENARIO_MASTER_FILE
                with open(SCENARIO_MASTER_FILE, 'r') as f:
                    master_scenarios = json.load(f)
                master_order = {s.get('Scenario_ID', s.get('Experiment_ID')): idx for idx, s in enumerate(master_scenarios)}
                
                query_exp_details = "SELECT * FROM experiments"
                exp_details_df = pd.read_sql_query(query_exp_details, self.db.get_connection())
                
                # Sort by master order
                if not exp_details_df.empty:
                    exp_details_df['master_idx'] = exp_details_df['experiment_id'].map(master_order)
                    exp_details_df = exp_details_df.sort_values(by='master_idx').drop(columns=['master_idx'])
                
                eval_details_cols = [
                    'experiment_id', 'category', 'method', 'tool', 
                    'expected_detection', 'actual_detection', 'alert_count',
                    'tp', 'tn', 'fp', 'fn', 'response_time', 'detection_result', 'experiment_status'
                ]
                # Ensure columns exist in case of old db
                for c in eval_details_cols:
                    if c not in exp_details_df.columns:
                        exp_details_df[c] = None

                exp_details_df = exp_details_df[eval_details_cols].rename(columns={
                    'experiment_id': 'Experiment_ID',
                    'category': 'Category',
                    'method': 'Method',
                    'tool': 'Tool',
                    'expected_detection': 'Expected Detection',
                    'actual_detection': 'Actual Detection',
                    'alert_count': 'Alert Count',
                    'tp': 'TP',
                    'tn': 'TN',
                    'fp': 'FP',
                    'fn': 'FN',
                    'response_time': 'Response Time',
                    'detection_result': 'Detection Result',
                    'experiment_status': 'Experiment Status'
                })
                exp_details_df.to_excel(writer, sheet_name='Evaluation Details', index=False)
                self._style_excel_sheet(writer.sheets['Evaluation Details'], exp_details_df, 'Evaluation Details')
            except Exception as e:
                logger.error(f"Error generating Evaluation Details: {e}")

            # Worksheet 3: Evaluation (Global Metrics)
            eval_cols = ["TP", "TN", "FP", "FN", "Accuracy", "Precision", "Recall", "False Positive Rate", "False Negative Rate", "Detection Rate", "Average Response Time", "Success Rate"]
            eval_data = {
                "TP": metrics.get("True Positives (TP)", 0),
                "TN": metrics.get("True Negatives (TN)", 0),
                "FP": metrics.get("False Positives (FP)", 0),
                "FN": metrics.get("False Negatives (FN)", 0),
                "Accuracy": f"{metrics.get('Accuracy', 0.0) * 100:.2f}%",
                "Precision": f"{metrics.get('Precision', 0.0) * 100:.2f}%",
                "Recall": f"{metrics.get('Recall', 0.0) * 100:.2f}%",
                "False Positive Rate": f"{metrics.get('False Positive Rate (FPR)', 0.0) * 100:.2f}%",
                "False Negative Rate": f"{metrics.get('False Negative Rate (FNR)', 0.0) * 100:.2f}%",
                "Detection Rate": f"{metrics.get('Detection Rate', 0.0) * 100:.2f}%",
                "Average Response Time": f"{metrics.get('Average Response Time', 0.0):.4f} s",
                "Success Rate": f"{metrics.get('Success Rate', 0.0) * 100:.2f}%"
            }
            eval_df = pd.DataFrame([eval_data])[eval_cols]
            eval_df.to_excel(writer, sheet_name='Evaluation', index=False)
            self._style_excel_sheet(writer.sheets['Evaluation'], eval_df, 'Evaluation')
            
            # Query experiments status for Summary
            query_exp = "SELECT * FROM experiments"
            try:
                exp_df = pd.read_sql_query(query_exp, self.db.get_connection(), parse_dates=['start_time', 'end_time'])
                total_exp = len(exp_df)
                completed_exp = len(exp_df[exp_df['experiment_status'] == 'COMPLETED'])
                rem_exp = total_exp - completed_exp
                start_time = exp_df['start_time'].min() if not exp_df['start_time'].isna().all() else None
                end_time = exp_df['end_time'].max() if not exp_df['end_time'].isna().all() else None
                if start_time and end_time:
                    duration = str(end_time - start_time)
                else:
                    duration = "N/A"
                
                cat_counts = exp_df['category'].value_counts().to_dict()
                info_disc = cat_counts.get("Information Disclosure", 0)
                brute_force = cat_counts.get("Brute Force", 0)
                sys_vuln = cat_counts.get("System Vulnerability", 0)
                exp_attempt = cat_counts.get("Exploit Attempt", 0)
                norm_traffic = cat_counts.get("Normal Traffic", 0)
                
            except Exception as e:
                total_exp, completed_exp, rem_exp = 100, 0, 100
                duration = "N/A"
                info_disc, brute_force, sys_vuln, exp_attempt, norm_traffic = 0,0,0,0,0

            # Worksheet 4: Summary (Includes Config Snapshot)
            summary_cols = ["Project Name", "Thesis Title", "Testing Date", "Testing Start", "Testing Finish", "Total Duration", "Hypervisor", "IDS Platform", "Snort Version", "Rule Version", "Target VM", "Attacker VM", "Total Experiments", "Completed", "Remaining", "Information Disclosure", "Brute Force", "System Vulnerability", "Exploit Attempt", "Normal Traffic", "TP", "TN", "FP", "FN", "Accuracy", "Precision", "Recall", "FPR", "FNR", "Detection Rate", "Average Response Time", "Excel Generation Time"]
            
            summary_data = {
                "Project Name": PROJECT_NAME,
                "Thesis Title": THESIS_TITLE,
                "Testing Date": pd.Timestamp.now().strftime("%Y-%m-%d"),
                "Testing Start": str(start_time) if start_time else "N/A",
                "Testing Finish": str(end_time) if end_time else "N/A",
                "Total Duration": duration,
                "Hypervisor": HYPERVISOR,
                "IDS Platform": IDS_PLATFORM,
                "Snort Version": SNORT_VERSION,
                "Rule Version": RULE_VERSION,
                "Target VM": TARGET_VM,
                "Attacker VM": ATTACKER_VM,
                "Total Experiments": total_exp,
                "Completed": completed_exp,
                "Remaining": rem_exp,
                "Information Disclosure": info_disc,
                "Brute Force": brute_force,
                "System Vulnerability": sys_vuln,
                "Exploit Attempt": exp_attempt,
                "Normal Traffic": norm_traffic,
                "TP": eval_data["TP"],
                "TN": eval_data["TN"],
                "FP": eval_data["FP"],
                "FN": eval_data["FN"],
                "Accuracy": eval_data["Accuracy"],
                "Precision": eval_data["Precision"],
                "Recall": eval_data["Recall"],
                "FPR": eval_data["False Positive Rate"],
                "FNR": eval_data["False Negative Rate"],
                "Detection Rate": eval_data["Detection Rate"],
                "Average Response Time": eval_data["Average Response Time"],
                "Excel Generation Time": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S")
            }
            summary_df = pd.DataFrame([summary_data])[summary_cols]
            summary_df.to_excel(writer, sheet_name='Summary', index=False)
            self._style_excel_sheet(writer.sheets['Summary'], summary_df, 'Summary')

            # Worksheet 5: Experiment Manifest (Req 7)
            manifest_data = {
                "Metric": [
                    "Framework Version", "Configuration Version", "Scenario Version",
                    "Snort Version", "Rule Version", "Python Version", "Operating System",
                    "Execution Date", "Database Version"
                ],
                "Value": [
                    "2.0.0 (Scientific Edition)", "1.0", "1.0 (100-test Fixed)",
                    SNORT_VERSION, RULE_VERSION, sys.version, platform.platform(),
                    pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S"), "SQLite 3"
                ]
            }
            manifest_df = pd.DataFrame(manifest_data)
            manifest_df.to_excel(writer, sheet_name='Experiment Manifest', index=False)
            self._style_excel_sheet(writer.sheets['Experiment Manifest'], manifest_df, 'Experiment Manifest')

        logger.info(f"Advanced Thesis-Quality Excel report generated at {path}")
        self.export_csv(df, metrics)

    def export_csv(self, df: pd.DataFrame, metrics: dict):
        """Exports data to CSV format for SPSS/R/Python compatibility."""
        if df.empty:
            return
            
        try:
            df.to_csv(self.output_dir / "ids_log.csv", index=False)
            
            attack_df = df.groupby(['category', 'method']).size().reset_index(name='Count').sort_values(by='Count', ascending=False)
            attack_df.to_csv(self.output_dir / "attack_summary.csv", index=False)
            
            tool_df = df['tool'].value_counts().reset_index()
            tool_df.columns = ['Tool', 'Count']
            tool_df.to_csv(self.output_dir / "tool_summary.csv", index=False)
            
            metrics_df = pd.DataFrame(list(metrics.items()), columns=['Metric', 'Value'])
            metrics_df.to_csv(self.output_dir / "evaluation.csv", index=False)
            
            logger.info("CSV reports generated successfully.")
        except Exception as e:
            logger.error(f"Failed to export CSV: {e}")
