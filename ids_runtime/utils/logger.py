"""
Logger Module
Configures logging for the IDS runtime system
"""
import logging
import sys
from datetime import datetime
import os


def setup_logger(name='ids_runtime', log_dir='logs', level=logging.INFO):
    """
    Setup logger with file and console handlers
    
    Args:
        name: Logger name
        log_dir: Directory for log files
        level: Logging level
    
    Returns:
        Logger instance
    """
    # Create logs directory if it doesn't exist
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)
    
    # Create logger
    logger = logging.getLogger(name)
    logger.setLevel(level)
    
    # Remove existing handlers
    logger.handlers = []
    
    # Create formatters
    file_formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    console_formatter = logging.Formatter(
        '%(levelname)s - %(message)s'
    )
    
    # File handler
    log_file = os.path.join(
        log_dir,
        f'{name}_{datetime.now().strftime("%Y%m%d_%H%M%S")}.log'
    )
    file_handler = logging.FileHandler(log_file)
    file_handler.setLevel(level)
    file_handler.setFormatter(file_formatter)
    
    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(console_formatter)
    
    # Add handlers to logger
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    
    logger.info(f"Logger initialized. Log file: {log_file}")
    
    return logger


def log_detection(logger, flow_key, analysis_result):
    """
    Log detection results
    
    Args:
        logger: Logger instance
        flow_key: Flow identifier (5-tuple)
        analysis_result: Dictionary containing analysis results
    """
    src_ip, dst_ip, src_port, dst_port, protocol = flow_key
    
    log_msg = (
        f"Flow {src_ip}:{src_port} -> {dst_ip}:{dst_port} (proto={protocol}) | "
        f"Anomaly: {analysis_result['is_anomaly']} | "
        f"Attack: {analysis_result['attack_type']} | "
        f"Confidence: {analysis_result['confidence']:.3f} | "
        f"Recon Error: {analysis_result['reconstruction_error']:.4f}"
    )
    
    if analysis_result['is_anomaly']:
        logger.warning(log_msg)
    else:
        logger.info(log_msg)
