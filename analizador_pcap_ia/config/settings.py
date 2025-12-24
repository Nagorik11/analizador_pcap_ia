import os
from pathlib import Path
from dotenv import load_dotenv

# Cargar variables de entorno
load_dotenv()

class Config:
    """Configuración básica"""
    
    # API Configuration
    GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
    
    # Directorios
    BASE_DIR = Path(__file__).parent.parent
    OUTPUT_DIR = BASE_DIR / "output"
    CAPTURES_DIR = OUTPUT_DIR / "captures"
    REPORTS_DIR = OUTPUT_DIR / "reports"
    LOGS_DIR = OUTPUT_DIR / "logs"
    
    # Configuración de captura
    DEFAULT_INTERFACE = "lo"  # loopback para pruebas
    DEFAULT_DURATION = 30  # segundos
    
    @classmethod
    def setup_directories(cls):
        """Crear directorios necesarios"""
        cls.CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
        cls.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        cls.LOGS_DIR.mkdir(parents=True, exist_ok=True)