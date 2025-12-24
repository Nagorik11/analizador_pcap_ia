"""
Utilidades para manejo de archivos y directorios
"""

import os
import shutil
import hashlib
import json
from pathlib import Path
from typing import List, Dict, Optional, Tuple
import zipfile
from datetime import datetime

class FileHandler:
    """Manejador de archivos para el sistema de análisis"""
    
    @staticmethod
    def find_pcap_files(directory: str, recursive: bool = True) -> List[Path]:
        """Encuentra todos los archivos PCAP en un directorio"""
        
        dir_path = Path(directory)
        if not dir_path.exists():
            return []
        
        patterns = ['*.pcap', '*.pcapng', '*.cap']
        pcap_files = []
        
        if recursive:
            for pattern in patterns:
                pcap_files.extend(dir_path.rglob(pattern))
        else:
            for pattern in patterns:
                pcap_files.extend(dir_path.glob(pattern))
        
        return pcap_files
    
    @staticmethod
    def validate_pcap_file(filepath: str) -> Tuple[bool, str]:
        """Valida si un archivo parece ser un PCAP válido"""
        
        path = Path(filepath)
        
        # Verificar existencia
        if not path.exists():
            return False, "El archivo no existe"
        
        # Verificar extensión
        valid_extensions = ['.pcap', '.pcapng', '.cap']
        if path.suffix.lower() not in valid_extensions:
            return False, f"Extensión inválida. Válidas: {', '.join(valid_extensions)}"
        
        # Verificar tamaño
        file_size = path.stat().st_size
        if file_size == 0:
            return False, "El archivo está vacío"
        if file_size > 500 * 1024 * 1024:  # 500MB
            return False, "El archivo es demasiado grande (>500MB)"
        
        # Verificar si es binario (lectura de primeros bytes)
        try:
            with open(path, 'rb') as f:
                header = f.read(4)
                # PCAP magic numbers comunes
                magic_numbers = [
                    b'\xa1\xb2\xc3\xd4',  # Big-endian
                    b'\xd4\xc3\xb2\xa1',  # Little-endian
                    b'\xa1\xb2\x3c\x4d',  # Modified
                    b'\x4d\x3c\xb2\xa1',  # Modified little-endian
                    b'\x0a\x0d\x0d\x0a'   # PCAPNG
                ]
                
                if header not in magic_numbers:
                    return False, "No es un archivo PCAP válido (magic number incorrecto)"
        except Exception as e:
            return False, f"Error al leer el archivo: {str(e)}"
        
        return True, "Archivo PCAP válido"
    
    @staticmethod
    def calculate_file_hash(filepath: str, algorithm: str = 'sha256') -> str:
        """Calcula el hash de un archivo"""
        
        hash_func = getattr(hashlib, algorithm, hashlib.sha256)
        
        with open(filepath, 'rb') as f:
            file_hash = hash_func()
            chunk = f.read(8192)
            while chunk:
                file_hash.update(chunk)
                chunk = f.read(8192)
        
        return file_hash.hexdigest()
    
    @staticmethod
    def create_backup(filepath: str, backup_dir: str = "backups") -> Optional[str]:
        """Crea una copia de seguridad de un archivo"""
        
        src_path = Path(filepath)
        if not src_path.exists():
            return None
        
        backup_path = Path(backup_dir)
        backup_path.mkdir(exist_ok=True)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_file = backup_path / f"{src_path.stem}_{timestamp}{src_path.suffix}"
        
        try:
            shutil.copy2(src_path, backup_file)
            return str(backup_file)
        except Exception as e:
            print(f"Error creando backup: {e}")
            return None
    
    @staticmethod
    def archive_results(results_dir: str, output_filename: str = None) -> str:
        """Archiva los resultados en un archivo ZIP"""
        
        results_path = Path(results_dir)
        if not results_path.exists():
            raise ValueError(f"Directorio no existe: {results_dir}")
        
        if output_filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_filename = f"analysis_results_{timestamp}.zip"
        
        zip_path = Path(output_filename)
        
        with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as zipf:
            for file_path in results_path.rglob('*'):
                if file_path.is_file():
                    arcname = file_path.relative_to(results_path)
                    zipf.write(file_path, arcname)
        
        return str(zip_path)
    
    @staticmethod
    def save_analysis_results(data: Dict, filename: str, format: str = 'json') -> str:
        """Guarda los resultados del análisis en diferentes formatos"""
        
        valid_formats = ['json', 'yaml', 'pickle']
        if format not in valid_formats:
            raise ValueError(f"Formato inválido. Válidos: {valid_formats}")
        
        output_path = Path(filename)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        
        if format == 'json':
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False, default=str)
        
        elif format == 'yaml':
            try:
                import yaml
                with open(output_path, 'w', encoding='utf-8') as f:
                    yaml.dump(data, f, default_flow_style=False, allow_unicode=True)
            except ImportError:
                print("⚠️ PyYAML no instalado. Instalar con: pip install pyyaml")
                return ""
        
        elif format == 'pickle':
            try:
                import pickle
                with open(output_path, 'wb') as f:
                    pickle.dump(data, f)
            except Exception as e:
                print(f"Error guardando pickle: {e}")
                return ""
        
        return str(output_path)
    
    @staticmethod
    def load_analysis_results(filename: str, format: str = 'json') -> Dict:
        """Carga resultados de análisis desde archivo"""
        
        if not Path(filename).exists():
            raise FileNotFoundError(f"Archivo no encontrado: {filename}")
        
        if format == 'json':
            with open(filename, 'r', encoding='utf-8') as f:
                return json.load(f)
        
        elif format == 'yaml':
            try:
                import yaml
                with open(filename, 'r', encoding='utf-8') as f:
                    return yaml.safe_load(f)
            except ImportError:
                raise ImportError("PyYAML no instalado. Instalar con: pip install pyyaml")
        
        elif format == 'pickle':
            try:
                import pickle
                with open(filename, 'rb') as f:
                    return pickle.load(f)
            except Exception as e:
                raise ValueError(f"Error cargando pickle: {e}")
        
        else:
            raise ValueError(f"Formato no soportado: {format}")
    
    @staticmethod
    def get_file_info(filepath: str) -> Dict:
        """Obtiene información detallada de un archivo"""
        
        path = Path(filepath)
        
        if not path.exists():
            return {}
        
        stats = path.stat()
        
        return {
            "filename": path.name,
            "path": str(path.absolute()),
            "size_bytes": stats.st_size,
            "size_human": FileHandler._bytes_to_human(stats.st_size),
            "created": datetime.fromtimestamp(stats.st_ctime).isoformat(),
            "modified": datetime.fromtimestamp(stats.st_mtime).isoformat(),
            "accessed": datetime.fromtimestamp(stats.st_atime).isoformat(),
            "md5": FileHandler.calculate_file_hash(filepath, 'md5'),
            "sha256": FileHandler.calculate_file_hash(filepath, 'sha256'),
            "extension": path.suffix.lower(),
            "is_file": path.is_file(),
            "is_dir": path.is_dir()
        }
    
    @staticmethod
    def clean_old_files(directory: str, days_old: int = 30, pattern: str = "*"):
        """Elimina archivos antiguos de un directorio"""
        
        dir_path = Path(directory)
        if not dir_path.exists():
            return
        
        cutoff_time = datetime.now().timestamp() - (days_old * 24 * 60 * 60)
        
        for file_path in dir_path.glob(pattern):
            if file_path.is_file():
                if file_path.stat().st_mtime < cutoff_time:
                    try:
                        file_path.unlink()
                        print(f"🗑️  Eliminado: {file_path.name}")
                    except Exception as e:
                        print(f"Error eliminando {file_path}: {e}")
    
    @staticmethod
    def _bytes_to_human(size_bytes: int) -> str:
        """Convierte bytes a formato legible"""
        
        if size_bytes == 0:
            return "0B"
        
        units = ['B', 'KB', 'MB', 'GB', 'TB']
        i = 0
        
        while size_bytes >= 1024 and i < len(units) - 1:
            size_bytes /= 1024.0
            i += 1
        
        return f"{size_bytes:.2f} {units[i]}"