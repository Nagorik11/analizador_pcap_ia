"""
Sistema de logging configurable para el análisis
"""

import logging
import sys
from pathlib import Path
from datetime import datetime
from typing import Optional
import json

class JSONFormatter(logging.Formatter):
    """Formateador de logs en formato JSON"""
    
    def format(self, record):
        log_record = {
            'timestamp': datetime.utcnow().isoformat() + 'Z',
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
            'module': record.module,
            'function': record.funcName,
            'line': record.lineno
        }
        
        if record.exc_info:
            log_record['exception'] = self.formatException(record.exc_info)
        
        # Agregar campos extra
        if hasattr(record, 'extra'):
            log_record.update(record.extra)
        
        return json.dumps(log_record, ensure_ascii=False)

class ColoredFormatter(logging.Formatter):
    """Formateador de logs con colores para consola"""
    
    COLORS = {
        'DEBUG': '\033[36m',      # Cyan
        'INFO': '\033[32m',       # Verde
        'WARNING': '\033[33m',    # Amarillo
        'ERROR': '\033[31m',      # Rojo
        'CRITICAL': '\033[41m',   # Fondo rojo
        'RESET': '\033[0m'        # Reset
    }
    
    def format(self, record):
        log_message = super().format(record)
        color = self.COLORS.get(record.levelname, self.COLORS['RESET'])
        return f"{color}{log_message}{self.COLORS['RESET']}"

class AnalysisLogger:
    """Logger configurable para el sistema de análisis"""
    
    _instance = None
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if not hasattr(self, 'initialized'):
            self.initialized = True
            self.logger = None
            self.log_dir = Path("logs")
            self.setup_logging()
    
    def setup_logging(self, log_level: str = "INFO", log_to_file: bool = True):
        """Configura el sistema de logging"""
        
        self.log_dir.mkdir(exist_ok=True)
        
        # Crear logger principal
        self.logger = logging.getLogger('pcap_analyzer')
        self.logger.setLevel(getattr(logging, log_level.upper()))
        
        # Limpiar handlers existentes
        self.logger.handlers.clear()
        
        # Handler para consola
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(getattr(logging, log_level.upper()))
        console_formatter = ColoredFormatter(
            '%(asctime)s | %(levelname)-8s | %(name)-15s | %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        console_handler.setFormatter(console_formatter)
        self.logger.addHandler(console_handler)
        
        # Handler para archivo (si se requiere)
        if log_to_file:
            timestamp = datetime.now().strftime("%Y%m%d")
            log_file = self.log_dir / f"pcap_analysis_{timestamp}.log"
            
            file_handler = logging.FileHandler(log_file, encoding='utf-8')
            file_handler.setLevel(logging.DEBUG)
            file_formatter = logging.Formatter(
                '%(asctime)s | %(levelname)-8s | %(name)-15s | %(module)s:%(funcName)s:%(lineno)d | %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            file_handler.setFormatter(file_formatter)
            self.logger.addHandler(file_handler)
        
        # Handler JSON para análisis estructurado
        json_log_file = self.log_dir / f"pcap_analysis_{timestamp}_structured.jsonl"
        json_handler = logging.FileHandler(json_log_file, encoding='utf-8')
        json_handler.setLevel(logging.INFO)
        json_formatter = JSONFormatter()
        json_handler.setFormatter(json_formatter)
        self.logger.addHandler(json_handler)
    
    def get_logger(self, name: str = None) -> logging.Logger:
        """Obtiene un logger con el nombre especificado"""
        if name:
            return logging.getLogger(f'pcap_analyzer.{name}')
        return self.logger
    
    def log_analysis_start(self, pcap_file: str, analysis_id: str = None):
        """Registra el inicio de un análisis"""
        logger = self.get_logger('analysis')
        extra = {
            'analysis_id': analysis_id or 'unknown',
            'pcap_file': pcap_file,
            'event': 'analysis_start',
            'timestamp': datetime.now().isoformat()
        }
        logger.info(f"Iniciando análisis de {pcap_file}", extra={'extra': extra})
    
    def log_analysis_end(self, pcap_file: str, success: bool, 
                        duration: float, analysis_id: str = None):
        """Registra el fin de un análisis"""
        logger = self.get_logger('analysis')
        extra = {
            'analysis_id': analysis_id or 'unknown',
            'pcap_file': pcap_file,
            'event': 'analysis_end',
            'success': success,
            'duration_seconds': duration,
            'timestamp': datetime.now().isoformat()
        }
        status = "completado exitosamente" if success else "falló"
        logger.info(f"Análisis de {pcap_file} {status} en {duration:.2f}s", 
                   extra={'extra': extra})
    
    def log_security_alert(self, alert_type: str, severity: str, 
                          message: str, metadata: dict = None):
        """Registra una alerta de seguridad"""
        logger = self.get_logger('security')
        extra = {
            'alert_type': alert_type,
            'severity': severity,
            'event': 'security_alert',
            'timestamp': datetime.now().isoformat(),
            'metadata': metadata or {}
        }
        
        log_message = f"[{severity}] {alert_type}: {message}"
        
        if severity == 'CRITICAL':
            logger.critical(log_message, extra={'extra': extra})
        elif severity == 'HIGH':
            logger.error(log_message, extra={'extra': extra})
        elif severity == 'MEDIUM':
            logger.warning(log_message, extra={'extra': extra})
        else:
            logger.info(log_message, extra={'extra': extra})
    
    def log_gemini_request(self, model: str, tokens: int, 
                          success: bool, error: str = None):
        """Registra una solicitud a Gemini API"""
        logger = self.get_logger('gemini')
        extra = {
            'model': model,
            'tokens_used': tokens,
            'success': success,
            'event': 'gemini_request',
            'timestamp': datetime.now().isoformat()
        }
        
        if error:
            extra['error'] = error
        
        if success:
            logger.info(f"Solicitud a {model} completada ({tokens} tokens)", 
                       extra={'extra': extra})
        else:
            logger.error(f"Error en solicitud a {model}: {error}", 
                        extra={'extra': extra})
    
    def log_performance(self, operation: str, duration: float, 
                       details: dict = None):
        """Registra métricas de performance"""
        logger = self.get_logger('performance')
        extra = {
            'operation': operation,
            'duration_seconds': duration,
            'event': 'performance_metric',
            'timestamp': datetime.now().isoformat(),
            'details': details or {}
        }
        logger.debug(f"{operation} tomó {duration:.3f}s", extra={'extra': extra})
    
    def get_recent_logs(self, lines: int = 100, level: str = None) -> list:
        """Obtiene logs recientes"""
        log_files = sorted(self.log_dir.glob("*.log"))
        if not log_files:
            return []
        
        recent_logs = []
        with open(log_files[-1], 'r', encoding='utf-8') as f:
            for line in f:
                if level:
                    if f"| {level.upper()}" in line:
                        recent_logs.append(line.strip())
                else:
                    recent_logs.append(line.strip())
        
        return recent_logs[-lines:] if lines > 0 else recent_logs
    
    def cleanup_old_logs(self, days: int = 30):
        """Elimina logs antiguos"""
        from utils.file_handler import FileHandler
        FileHandler.clean_old_files(str(self.log_dir), days_old=days, pattern="*.log")
        FileHandler.clean_old_files(str(self.log_dir), days_old=days, pattern="*.jsonl")

# Instancia global del logger
logger = AnalysisLogger()