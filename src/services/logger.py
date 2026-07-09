import logging
import sys
from pathlib import Path

def setup_logger(name="ids_analyzer"):
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)

    # Console Handler (Only Warning and above, to keep console clean for progress)
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.WARNING)
    formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
    ch.setFormatter(formatter)

    # File Handlers
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    
    # Debug log (all levels)
    fh_debug = logging.FileHandler(log_dir / "debug.log")
    fh_debug.setLevel(logging.DEBUG)
    fh_debug.setFormatter(formatter)
    
    # Analysis log (INFO and above)
    fh_analysis = logging.FileHandler(log_dir / "analysis.log")
    fh_analysis.setLevel(logging.INFO)
    fh_analysis.setFormatter(formatter)
    
    # Error log (ERROR and above)
    fh_error = logging.FileHandler(log_dir / "error.log")
    fh_error.setLevel(logging.ERROR)
    fh_error.setFormatter(formatter)

    if not logger.handlers:
        logger.addHandler(ch)
        logger.addHandler(fh_debug)
        logger.addHandler(fh_analysis)
        logger.addHandler(fh_error)

    return logger

logger = setup_logger()
