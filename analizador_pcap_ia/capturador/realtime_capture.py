#!/usr/bin/env python3
"""
Módulo de captura de tráfico en tiempo real
Captura X segundos, preprocesa y dispara análisis automático
"""

import pyshark
import threading
import time
import signal
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional, Callable, List
from dataclasses import dataclass
from queue import Queue
import json

from config.settings import Config

@dataclass
class CaptureConfig:
    """Configuración de captura"""
    interface: str = "eth0"
    duration: int = 60  # segundos
    packet_limit: int = 0  # 0 = sin límite
    bpf_filter: str = ""  # Filtro BPF
    output_dir: Path = Config.OUTPUT_DIR / "captures"
    auto_analyze: bool = True
    analyze_format: str = "html"

class RealtimeCapture:
    """Captura tráfico en tiempo real por X segundos"""
    
    def __init__(self, config: CaptureConfig):
        self.config = config
        self.capture = None
        self.is_capturing = False
        self.packet_count = 0
        self.start_time = None
        self.output_file = None
        self.packet_queue = Queue()
        
        # Crear directorio de salida
        self.config.output_dir.mkdir(parents=True, exist_ok=True)
    
    def start_capture(self, callback: Optional[Callable] = None):
        """Inicia la captura por X segundos"""
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_file = self.config.output_dir / f"capture_{timestamp}.pcap"
        
        print(f"🎯 Iniciando captura en {self.config.interface} por {self.config.duration} segundos...")
        print(f"📁 Archivo: {self.output_file}")
        print(f"🎯 Filtro: {self.config.bpf_filter or 'Ninguno'}")
        
        # Configurar captura
        capture_params = {
            'interface': self.config.interface,
            'output_file': str(self.output_file),
            'use_json': False,
            'include_raw': True,
            'display_filter': self.config.bpf_filter
        }
        
        # Iniciar captura en hilo separado
        self.is_capturing = True
        self.start_time = datetime.now()
        
        # Hilo para captura
        capture_thread = threading.Thread(
            target=self._capture_thread,
            args=(capture_params, callback)
        )
        capture_thread.daemon = True
        capture_thread.start()
        
        # Temporizador para detener captura
        if self.config.duration > 0:
            timer_thread = threading.Timer(
                self.config.duration,
                self.stop_capture,
                args=[callback]
            )
            timer_thread.daemon = True
            timer_thread.start()
        
        # Esperar a que termine la captura
        capture_thread.join(timeout=self.config.duration + 5)
        
        return self.output_file
    
    def _capture_thread(self, params: dict, callback: Optional[Callable] = None):
        """Hilo de captura principal"""
        try:
            # Iniciar captura con tshark (más eficiente para capturas largas)
            import subprocess
            cmd = [
                'tshark',
                '-i', params['interface'],
                '-a', f'duration:{self.config.duration}',
                '-w', str(self.output_file)
            ]
            
            if self.config.bpf_filter:
                cmd.extend(['-f', self.config.bpf_filter])
            
            print(f"📡 Ejecutando: {' '.join(cmd)}")
            process = subprocess.run(cmd, capture_output=True, text=True)
            
            if process.returncode == 0:
                print(f"✅ Captura completada: {self.output_file}")
                self.is_capturing = False
                
                # Llamar callback si existe
                if callback and callable(callback):
                    callback(self.output_file)
                    
                # Análisis automático
                if self.config.auto_analyze:
                    self._trigger_analysis(self.output_file)
                    
            else:
                print(f"❌ Error en captura: {process.stderr}")
                
        except Exception as e:
            print(f"❌ Error en captura: {str(e)}")
            self.is_capturing = False
    
    def _trigger_analysis(self, pcap_file: Path):
        """Dispara análisis automático después de la captura"""
        print(f"🤖 Iniciando análisis automático de {pcap_file.name}...")
        
        try:
            # Importar dinámicamente para evitar dependencias circulares
            from analizador.pcap_processor import PCAPProcessor
            from analizador.gemini_analyzer import GeminiAnalyzer
            from analizador.report_generator import ReportGenerator
            
            # Procesar PCAP
            processor = PCAPProcessor(str(pcap_file))
            pcap_data = processor.process(max_packets=Config.MAX_PACKETS)
            
            # Analizar con Gemini
            analyzer = GeminiAnalyzer()
            gemini_result = analyzer.analyze_pcap_data(pcap_data)
            
            # Generar reporte
            report_gen = ReportGenerator(pcap_data, gemini_result)
            
            if self.config.analyze_format == "html":
                report_path = report_gen.generate_html_report()
            elif self.config.analyze_format == "json":
                report_path = report_gen.generate_json_report()
            else:
                report_path = report_gen.generate_text_report()
            
            print(f"📊 Reporte generado: {report_path}")
            
            # Enviar notificación si hay alertas críticas
            self._send_notifications(pcap_data, gemini_result, pcap_file)
            
        except Exception as e:
            print(f"⚠️ Error en análisis automático: {str(e)}")
    
    def _send_notifications(self, pcap_data: dict, gemini_result: dict, pcap_file: Path):
        """Envía notificaciones basadas en los hallazgos"""
        critical_alerts = [a for a in pcap_data.get('alerts', []) 
                          if a.get('severity') in ['HIGH', 'CRITICAL']]
        
        if critical_alerts:
            print(f"🚨 ALERTAS CRÍTICAS DETECTADAS: {len(critical_alerts)}")
            
            # Aquí puedes integrar:
            # - Email (SMTP)
            # - Slack/Teams webhooks
            # - SMS
            # - Syslog
            
            for alert in critical_alerts[:3]:  # Solo las 3 más críticas
                print(f"   • {alert.get('message')}")
    
    def stop_capture(self, callback: Optional[Callable] = None):
        """Detiene la captura manualmente"""
        if self.is_capturing:
            print("🛑 Deteniendo captura...")
            self.is_capturing = False
            
            if self.capture:
                try:
                    self.capture.close()
                except:
                    pass
            
            if callback and callable(callback):
                callback(self.output_file)
    
    def get_capture_stats(self) -> dict:
        """Obtiene estadísticas de la captura en curso"""
        if not self.is_capturing:
            return {"status": "stopped"}
        
        elapsed = (datetime.now() - self.start_time).seconds
        progress = (elapsed / self.config.duration * 100) if self.config.duration > 0 else 0
        
        return {
            "status": "capturing",
            "interface": self.config.interface,
            "elapsed_seconds": elapsed,
            "duration_seconds": self.config.duration,
            "progress_percent": min(progress, 100),
            "packet_count": self.packet_count,
            "output_file": str(self.output_file) if self.output_file else None,
            "start_time": self.start_time.isoformat()
        }

class ScheduledCapture:
    """Programador de capturas automáticas"""
    
    def __init__(self):
        self.scheduled_tasks = []
        self.running = False
        
    def schedule_capture(self, interface: str, interval_minutes: int,
                        duration_seconds: int, bpf_filter: str = ""):
        """Programa capturas periódicas"""
        
        task = {
            'interface': interface,
            'interval': interval_minutes,
            'duration': duration_seconds,
            'filter': bpf_filter,
            'next_run': datetime.now(),
            'enabled': True
        }
        
        self.scheduled_tasks.append(task)
        return task
    
    def start_scheduler(self):
        """Inicia el programador"""
        self.running = True
        print("⏰ Iniciando programador de capturas automáticas...")
        
        while self.running:
            now = datetime.now()
            
            for task in self.scheduled_tasks:
                if task['enabled'] and now >= task['next_run']:
                    # Ejecutar captura
                    print(f"🕐 Ejecutando captura programada: {task['interface']}")
                    
                    config = CaptureConfig(
                        interface=task['interface'],
                        duration=task['duration'],
                        bpf_filter=task['filter'],
                        auto_analyze=True
                    )
                    
                    capture = RealtimeCapture(config)
                    capture.start_capture()
                    
                    # Calcular próxima ejecución
                    task['next_run'] = now + timedelta(minutes=task['interval'])
            
            # Esperar 60 segundos antes de revisar nuevamente
            time.sleep(60)
    
    def stop_scheduler(self):
        """Detiene el programador"""
        self.running = False

def capture_and_analyze(interface: str = "eth0", 
                       duration: int = 60,
                       bpf_filter: str = "",
                       output_format: str = "html"):
    """
    Función de alto nivel: Captura + Análisis automático
    
    Args:
        interface: Interfaz de red (eth0, wlan0, etc.)
        duration: Segundos a capturar
        bpf_filter: Filtro BPF (ej: "port 80", "host 192.168.1.1")
        output_format: Formato del reporte (html, json, txt)
    """
    
    # Configurar captura
    config = CaptureConfig(
        interface=interface,
        duration=duration,
        bpf_filter=bpf_filter,
        auto_analyze=True,
        analyze_format=output_format
    )
    
    # Crear capturador
    capturador = RealtimeCapture(config)
    
    # Función callback cuando termine la captura
    def on_capture_complete(pcap_file):
        if pcap_file and pcap_file.exists():
            print(f"🎉 Captura completada: {pcap_file.name}")
            print(f"📊 Análisis iniciado automáticamente...")
        else:
            print("⚠️ No se pudo crear el archivo de captura")
    
    # Iniciar captura
    try:
        pcap_file = capturador.start_capture(callback=on_capture_complete)
        return pcap_file
    except KeyboardInterrupt:
        print("\n🛑 Captura interrumpida por el usuario")
        capturador.stop_capture()
        return None
    except Exception as e:
        print(f"❌ Error en captura: {str(e)}")
        return None