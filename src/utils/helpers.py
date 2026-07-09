def calculate_accuracy(tp: int, tn: int, fp: int, fn: int) -> float:
    """Calculates accuracy."""
    total = tp + tn + fp + fn
    if total == 0:
        return 0.0
    return (tp + tn) / total

def calculate_precision(tp: int, fp: int) -> float:
    """Calculates precision."""
    if (tp + fp) == 0:
        return 0.0
    return tp / (tp + fp)

def calculate_recall(tp: int, fn: int) -> float:
    """Calculates recall (True Positive Rate / Detection Rate)."""
    if (tp + fn) == 0:
        return 0.0
    return tp / (tp + fn)

def calculate_specificity(tn: int, fp: int) -> float:
    """Calculates specificity (True Negative Rate)."""
    if (tn + fp) == 0:
        return 0.0
    return tn / (tn + fp)

def calculate_f1_score(precision: float, recall: float) -> float:
    """Calculates F1 Score."""
    if (precision + recall) == 0:
        return 0.0
    return 2 * (precision * recall) / (precision + recall)

def calculate_fpr(fp: int, tn: int) -> float:
    """Calculates False Positive Rate."""
    if (fp + tn) == 0:
        return 0.0
    return fp / (fp + tn)

def calculate_fnr(fn: int, tp: int) -> float:
    """Calculates False Negative Rate."""
    if (fn + tp) == 0:
        return 0.0
    return fn / (fn + tp)
