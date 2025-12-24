#!/usr/bin/env python3
"""
Script principal para captura en tiempo real + análisis automático
"""

import argparse
import sys
import time
from datetime import datetime
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn

from config.settings import Config
from capturador.realtime_capture import capture_and_analyze, ScheduledCapture, CaptureConfig
from capturador.interface_monitor import InterfaceMonitor
from analizador.pcap_processor import PCAPProcessor
from analizador.gemini_analyzer import GeminiAnalyzer

console = Console()

def main():
    """Función principal con interfaz de línea de comandos"""
    
    parser = argparse.ArgumentParser(
        description="Sistema de Captura y Análisis en Tiempo Real",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  %(prog)s --capture 60                     # Captura 60 segundos
  %(prog)s --capture 300 --filter "port 80" # Captura 5 minutos solo HTTP
  %(prog)s --list-interfaces               # Lista interfaces disponibles
  %(prog)s --schedule 30 60                # Captura 60s cada 30 minutos
  %(prog)s --interface wlan0 --capture 120  # Captura en WiFi por 2 min
        """
    )
    
    parser.add_argument("--capture", type=int, 
                       help="Segundos a capturar (ej: 60 para 1 minuto)")
    parser.add_argument("--interface", default="auto",
                       help="Interfaz de red (ej: eth0, wlan0). 'auto' para autodetectar")
    parser.add_argument("--filter", default="",
                       help="Filtro BPF (ej: 'port 443', 'host 8.8.8.8')")
    parser.add_argument("--format", choices=["html", "json", "txt", "all"], 
                       default="html", help="Formato del reporte")
    parser.add_argument("--list-interfaces", action="store_true",
                       help="Listar interfaces de red disponibles")
    parser.add_argument("--schedule", type=int, nargs=2,
                       metavar=("INTERVALO", "DURACION"),
                       help="Programar capturas cada X minutos por Y segundos")
    parser.add_argument("--monitor", action="store_true",
                       help="Modo monitoreo continuo")
    parser.add_argument("--output", type=Path, default=Config.OUTPUT_DIR,
                       help="Directorio de salida para reportes")
    
    args = parser.parse_args()
    
    # Configurar directorio de salida
    Config.OUTPUT_DIR = args.output
    Config.setup_directories()
    
    # Mostrar banner
    console.print(Panel.fit(
        "[bold cyan]🎯 SISTEMA DE CAPTURA Y ANÁLISIS EN TIEMPO REAL[/bold cyan]\n"
        "[white]Captura PCAP → Preprocesa → Analiza con IA → Genera Reporte[/white]",
        border_style="cyan"
    ))
    
    # Listar interfaces si se solicita
    if args.list_interfaces:
        monitor = InterfaceMonitor()
        interfaces = monitor.get_available_interfaces()
        
        table = Table(title="📡 Interfaces de Red Disponibles")
        table.add_column("Nombre", style="cyan")
        table.add_column("IP", style="green")
        table.add_column("MAC", style="yellow")
        table.add_column("Estado", style="magenta")
        table.add_column("Descripción", style="white")
        
        for iface in interfaces:
            status = "[green]UP[/green]" if iface.is_up else "[red]DOWN[/red]"
            table.add_row(
                iface.name,
                iface.ip_address if iface.ip_address else "Sin IP",
                iface.mac_address[:17] if iface.mac_address else "N/A",
                status,
                iface.description[:30]
            )
        
        console.print(table)
        
        # Recomendar interfaz
        recommended = monitor.select_best_interface()
        console.print(f"\n[bold yellow]💡 Interfaz recomendada: {recommended}[/bold yellow]")
        return
    
    # Detectar interfaz automáticamente si es necesario
    interface = args.interface
    if interface == "auto":
        monitor = InterfaceMonitor()
        interface = monitor.select_best_interface()
        console.print(f"[bold green]🔍 Interfaz seleccionada automáticamente: {interface}[/bold green]")
    
    # Modo programado
    if args.schedule:
        interval_minutes, duration_seconds = args.schedule
        
        console.print(Panel.fit(
            f"[bold yellow]⏰ MODO PROGRAMADO ACTIVADO[/bold yellow]\n"
            f"[white]• Captura cada: {interval_minutes} minutos\n"
            f"• Duración: {duration_seconds} segundos\n"
            f"• Interfaz: {interface}\n"
            f"• Filtro: {args.filter or 'Ninguno'}[/white]",
            border_style="yellow"
        ))
        
        scheduler = ScheduledCapture()
        scheduler.schedule_capture(
            interface=interface,
            interval_minutes=interval_minutes,
            duration_seconds=duration_seconds,
            bpf_filter=args.filter
        )
        
        try:
            scheduler.start_scheduler()
        except KeyboardInterrupt:
            console.print("\n[yellow]🛑 Programa interrumpido por el usuario[/yellow]")
            scheduler.stop_scheduler()
        
        return
    
    # Modo monitoreo continuo
    if args.monitor:
        console.print(Panel.fit(
            "[bold magenta]👁️  MODO MONITOREO CONTINUO[/bold magenta]\n"
            "[white]Presiona Ctrl+C para detener[/white]",
            border_style="magenta"
        ))
        
        capture_count = 0
        try:
            while True:
                console.print(f"\n[bold]📦 Captura #{capture_count + 1}[/bold]")
                
                # Capturar por 300 segundos (5 minutos)
                pcap_file = capture_and_analyze(
                    interface=interface,
                    duration=300,
                    bpf_filter=args.filter,
                    output_format=args.format
                )
                
                if pcap_file:
                    capture_count += 1
                    console.print(f"[green]✅ Captura {capture_count} completada[/green]")
                
                # Esperar 60 segundos antes de la próxima captura
                console.print("[cyan]⏳ Esperando 60 segundos para próxima captura...[/cyan]")
                time.sleep(60)
                
        except KeyboardInterrupt:
            console.print(f"\n[yellow]📊 Total de capturas realizadas: {capture_count}[/yellow]")
            return
    
    # Modo captura única
    if args.capture:
        console.print(Panel.fit(
            f"[bold green]🎬 INICIANDO CAPTURA[/bold green]\n"
            f"[white]• Duración: {args.capture} segundos\n"
            f"• Interfaz: {interface}\n"
            f"• Filtro: {args.filter or 'Ninguno'}\n"
            f"• Formato: {args.format}[/white]",
            border_style="green"
        ))
        
        # Mostrar progreso
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console
        ) as progress:
            
            task = progress.add_task(
                f"[cyan]Capturando en {interface}...",
                total=args.capture
            )
            
            # Función para actualizar progreso (se llamaría desde otro hilo)
            # En una implementación real, usaríamos callbacks o threading
            
            # Ejecutar captura
            pcap_file = capture_and_analyze(
                interface=interface,
                duration=args.capture,
                bpf_filter=args.filter,
                output_format=args.format
            )
            
            progress.update(task, completed=args.capture)
        
        if pcap_file:
            console.print(f"\n[bold green]✅ CAPTURA COMPLETADA EXITOSAMENTE[/bold green]")
            console.print(f"[white]Archivo PCAP: {pcap_file}[/white]")
            
            # Mostrar ubicación de reportes
            reports_dir = Config.OUTPUT_DIR / "reports"
            if reports_dir.exists():
                report_files = list(reports_dir.glob("*.html")) + list(reports_dir.glob("*.json"))
                if report_files:
                    latest = max(report_files, key=lambda x: x.stat().st_mtime)
                    console.print(f"[white]📄 Reporte generado: {latest}[/white]")
        
        else:
            console.print("[red]❌ ERROR EN LA CAPTURA[/red]")
        
        return
    
    # Si no hay argumentos, mostrar ayuda
    parser.print_help()

if __name__ == "__main__":
    # Verificar permisos
    import os
    if os.geteuid() != 0 and platform.system().lower() == "linux":
        console.print("[red]⚠️  ADVERTENCIA: Se recomienda ejecutar con sudo para captura completa[/red]")
        console.print("[yellow]   Algunas interfaces pueden requerir permisos de root[/yellow]")
    
    main()