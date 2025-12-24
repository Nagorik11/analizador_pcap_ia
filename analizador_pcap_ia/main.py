#!/usr/bin/env python3
"""
Sistema de Análisis de PCAPs con IA
Punto de entrada principal
"""

import argparse
import sys
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn

from config.settings import Config
from analizador.pcap_processor import PCAPProcessor
from analizador.gemini_analyzer import GeminiAnalyzer
from analizador.report_generator import ReportGenerator

console = Console()

def main():
    """Función principal"""
    
    # Configurar argumentos de línea de comandos
    parser = argparse.ArgumentParser(
        description="Analizador de PCAPs con IA Gemini",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  %(prog)s captura.pcap                      # Analizar un archivo PCAP
  %(prog)s -d muestras/                      # Analizar todos los PCAPs en un directorio
  %(prog)s captura.pcap --visualize          # Generar visualizaciones
  %(prog)s captura.pcap --format html        # Generar reporte HTML
        """
    )
    
    parser.add_argument("input", help="Archivo PCAP o directorio con PCAPs")
    parser.add_argument("-o", "--output", default="output", help="Directorio de salida")
    parser.add_argument("-f", "--format", choices=["txt", "json", "html", "all"], 
                       default="all", help="Formato de reporte")
    parser.add_argument("-v", "--visualize", action="store_true", help="Generar visualizaciones")
    parser.add_argument("-l", "--limit", type=int, default=1000, 
                       help="Límite de paquetes a procesar")
    parser.add_argument("--api-key", help="API Key de Gemini (alternativa a .env)")
    
    args = parser.parse_args()
    
    # Configurar API key si se proporciona
    if args.api_key:
        Config.GEMINI_API_KEY = args.api_key
    
    # Verificar API key
    if not Config.GEMINI_API_KEY:
        console.print("[red]❌ Error: No se encontró API Key de Gemini[/red]")
        console.print("Solución:")
        console.print("1. Crea un archivo .env con: GEMINI_API_KEY=tu_clave_aqui")
        console.print("2. Usa --api-key tu_clave_aqui")
        sys.exit(1)
    
    # Configurar directorios
    Config.setup_directories()
    
    # Obtener lista de archivos PCAP
    pcap_files = []
    input_path = Path(args.input)
    
    if input_path.is_file():
        if input_path.suffix.lower() == '.pcap':
            pcap_files = [input_path]
        else:
            console.print(f"[red]❌ Error: {args.input} no es un archivo .pcap[/red]")
            sys.exit(1)
    elif input_path.is_dir():
        pcap_files = list(input_path.glob("*.pcap")) + list(input_path.glob("*.pcapng"))
        if not pcap_files:
            console.print(f"[yellow]⚠️  No se encontraron archivos .pcap en {args.input}[/yellow]")
            sys.exit(0)
    else:
        console.print(f"[red]❌ Error: {args.input} no existe[/red]")
        sys.exit(1)
    
    console.print(Panel.fit(
        f"[bold cyan]🔍 Análisis de PCAPs con IA[/bold cyan]\n"
        f"[white]Archivos a procesar: {len(pcap_files)}[/white]\n"
        f"[white]Modelo Gemini: {Config.GEMINI_MODEL}[/white]",
        border_style="cyan"
    ))
    
    # Procesar cada archivo
    for pcap_file in pcap_files:
        console.print(f"\n[bold]📂 Procesando: {pcap_file.name}[/bold]")
        
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console
        ) as progress:
            
            task1 = progress.add_task("[cyan]Procesando PCAP...", total=None)
            
            # 1. Procesar PCAP
            processor = PCAPProcessor(str(pcap_file))
            pcap_data = processor.process(max_packets=args.limit)
            
            progress.update(task1, completed=True)
            task2 = progress.add_task("[green]Analizando con Gemini...", total=None)
            
            # 2. Analizar con Gemini
            analyzer = GeminiAnalyzer()
            gemini_result = analyzer.analyze_pcap_data(pcap_data)
            
            progress.update(task2, completed=True)
            task3 = progress.add_task("[yellow]Generando reportes...", total=None)
            
            # 3. Generar reportes
            report_gen = ReportGenerator(pcap_data, gemini_result)
            
            if args.format in ["txt", "all"]:
                report_gen.generate_text_report()
            
            if args.format in ["json", "all"]:
                report_gen.generate_json_report()
            
            if args.format in ["html", "all"]:
                report_gen.generate_html_report()
            
            # 4. Generar visualizaciones si se solicita
            if args.visualize:
                from analizador.visualizer import Visualizer
                visualizer = Visualizer(pcap_data)
                visualizer.generate_all_visualizations()
            
            progress.update(task3, completed=True)
        
        # Mostrar resumen
        _display_summary(pcap_data, gemini_result, pcap_file.name)
    
    console.print("\n[bold green]✅ Análisis completado exitosamente![/bold green]")
    console.print(f"[white]Reportes guardados en: {Config.OUTPUT_DIR}[/white]")

def _display_summary(pcap_data: dict, gemini_result: dict, filename: str):
    """Muestra un resumen del análisis en consola"""
    
    console.print(f"\n[bold cyan]📊 RESUMEN: {filename}[/bold cyan]")
    
    # Tabla de estadísticas
    stats = pcap_data.get('statistics', {}).get('general', {})
    
    table = Table(title="Estadísticas del Tráfico")
    table.add_column("Métrica", style="cyan")
    table.add_column("Valor", style="white")
    
    table.add_row("Paquetes totales", str(stats.get('total_packets', 0)))
    table.add_row("IPs origen únicas", str(stats.get('unique_src_ips', 0)))
    table.add_row("IPs destino únicas", str(stats.get('unique_dst_ips', 0)))
    table.add_row("Puertos únicos", str(stats.get('unique_ports', 0)))
    table.add_row("Alertas de seguridad", str(len(pcap_data.get('alerts', []))))
    
    console.print(table)
    
    # Alertas críticas
    critical_alerts = [a for a in pcap_data.get('alerts', []) 
                      if a.get('severity') in ['HIGH', 'CRITICAL']]
    
    if critical_alerts:
        console.print("\n[bold red]🚨 ALERTAS CRÍTICAS:[/bold red]")
        for alert in critical_alerts[:3]:  # Mostrar solo las 3 más críticas
            console.print(f"  • {alert.get('message', 'Sin descripción')}")
    
    # Nivel de riesgo
    if gemini_result.get('success'):
        risk_level = gemini_result.get('analysis', {}).get('risk_level', 'NO DETERMINADO')
        color = {
            'CRÍTICO': 'red',
            'ALTO': 'red',
            'MEDIO': 'yellow',
            'BAJO': 'green'
        }.get(risk_level, 'white')
        
        console.print(f"\n[bold {color}]📈 NIVEL DE RIESGO: {risk_level}[/bold {color}]")

if __name__ == "__main__":
    main()