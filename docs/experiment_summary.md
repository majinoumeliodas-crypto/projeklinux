# IDS Evaluation Framework - Experiment Summary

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
