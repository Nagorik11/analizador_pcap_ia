#!/usr/bin/env python3
"""
Sistema mejorado con análisis de IA
"""

import os
import sys
from pathlib import Path
import argparse

# Añadir directorio actual al path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from capturador.main_simple import SimplePCAPCapture, list_interfaces
from analizador.gemini_analyzer import analyze_pcap_with_ai
from config.settings import Config
# Añade esta importación al inicio
from preprocessor.pcap_preprocessor import preprocess_pcap, PCAPPreprocessor

# Modifica la función capture_and_analyze
def capture_and_analyze(duration: int, interface: str, filter_str: str, use_ai: bool = True):
    """Captura y analiza con/sin IA CON PREPROCESAMIENTO"""
    
    print(f"\n{'='*60}")
    print("🎯 CAPTURA + PREPROCESAMIENTO + ANÁLISIS")
    print("="*60)
    
    # ... código anterior de captura ...
    
    if not pcap_file:
        print("❌ No se pudo completar la captura")
        return
    
    # PREPROCESAMIENTO AVANZADO
    print(f"\n🔧 PREPROCESANDO CAPTURA...")
    preprocessed_data = preprocess_pcap(str(pcap_file))
    
    if "error" in preprocessed_data:
        print(f"❌ Error en preprocesamiento: {preprocessed_data['error']}")
        # Fallback a análisis básico
        capturador.analyze_basic(pcap_file)
    else:
        # Mostrar resumen del preprocesamiento
        print(f"\n📋 RESUMEN DE PREPROCESAMIENTO:")
        print("-"*40)
        
        metadata = preprocessed_data.get('metadata', {})
        ai_summary = metadata.get('ai_ready_summary', {})
        
        print(f"📁 Archivo: {metadata.get('filename', 'N/A')}")
        print(f"📊 Tamaño: {metadata.get('size_mb', 0):.2f} MB")
        print(f"⏱️  Duración: {ai_summary.get('capture_overview', {}).get('duration', 0):.1f}s")
        
        security = ai_summary.get('security_assessment', {})
        print(f"🛡️  Score riesgo: {security.get('risk_score', 0)}/100")
        print(f"🚨 Alertas: {security.get('total_alerts', 0)} total, {security.get('critical_alerts', 0)} críticas")
    
    # Análisis con IA (si está habilitado y tenemos datos preprocesados)
    if use_ai and "error" not in preprocessed_data:
        print(f"\n{'='*60}")
        print("🧠 ENVIANDO DATOS PREPROCESADOS A GEMINI AI")
        print("="*60)
        
        # Usar los datos preprocesados para el análisis IA
        from analizador.gemini_analyzer import GeminiPCAPAnalyzer
        
        analyzer = GeminiPCAPAnalyzer()
        if analyzer.available:
            # Enviar el resumen preprocesado a Gemini
            result = analyzer.analyze_with_gemini({
                "preprocessed_summary": preprocessed_data.get('metadata', {}).get('ai_ready_summary', {}),
                "security_indicators": preprocessed_data.get('security_indicators', []),
                "ai_ready_text": preprocessed_data.get('ai_ready_data', '')
            })
            
            if result.get("success"):
                print("\n✅ Análisis IA completado con datos preprocesados!")
                
                # Generar reporte combinado
                combined_result = {
                    "preprocessing": preprocessed_data,
                    "gemini_analysis": result.get('gemini_analysis', {})
                }
                
                report_file = analyzer.generate_report(combined_result, "txt")
                print(f"📄 Reporte combinado: {report_file}")
            else:
                print(f"\n❌ Error en análisis IA: {result.get('error', 'Desconocido')}")
                
                # Generar reporte básico
                report_file = analyzer.generate_report(combined_result, "txt")
                print(f"📄 Reporte básico: {report_file}")
        else:
            print("\n❌ Gemini AI no disponible")
            
            # Generar reporte básico
            report_file = analyzer.generate_report(combined_result, "txt")
            print(f"📄 Reporte básico: {report_file}")
def capture_and_analyze(duration: int, interface: str, filter_str: str, use_ai: bool = True):
    """Captura y analiza con/sin IA"""
    
    print(f"\n{'='*60}")
    print("🎯 CAPTURA Y ANÁLISIS AUTOMÁTICO")
    print("="*60)
    
    # Configurar directorios
    Config.setup_directories()
    
    # Crear capturador
    capturador = SimplePCAPCapture(interface)
    
    # Realizar captura
    print(f"\n📡 Capturando {duration} segundos en {interface}...")
    pcap_file = capturador.capture(duration, filter_str)
    
    if not pcap_file:
        print("❌ No se pudo completar la captura")
        return
    
    # Análisis básico
    print(f"\n🔍 Realizando análisis básico...")
    capturador.analyze_basic(pcap_file)
    
    # Análisis con IA si está solicitado
    if use_ai:
        print(f"\n{'='*60}")
        print("🧠 SOLICITANDO ANÁLISIS CON INTELIGENCIA ARTIFICIAL")
        print("="*60)
        
        result = analyze_pcap_with_ai(pcap_file)
        
        if result and result.get("success"):
            print("\n✅ Análisis con IA completado exitosamente!")
        else:
            print("\nℹ️  Análisis básico completado (IA no disponible)")
    
    print(f"\n📁 Archivo PCAP: {pcap_file}")
    print(f"📊 Reportes en: {Config.REPORTS_DIR}")
    print("\n" + "="*60)

def analyze_existing_pcap(pcap_path: str, use_ai: bool = True):
    """Analiza un archivo PCAP existente"""
    
    pcap_file = Path(pcap_path)
    
    if not pcap_file.exists():
        print(f"❌ Archivo no encontrado: {pcap_path}")
        return
    
    print(f"\n{'='*60}")
    print(f"📁 ANALIZANDO ARCHIVO EXISTENTE: {pcap_file.name}")
    print("="*60)
    
    Config.setup_directories()
    
    # Análisis básico
    capturador = SimplePCAPCapture()
    capturador.analyze_basic(pcap_file)
    
    # Análisis con IA si está solicitado
    if use_ai:
        print(f"\n{'='*60}")
        print("🧠 SOLICITANDO ANÁLISIS CON INTELIGENCIA ARTIFICIAL")
        print("="*60)
        
        result = analyze_pcap_with_ai(pcap_file)
        
        if result and result.get("success"):
            print("\n✅ Análisis con IA completado exitosamente!")
        else:
            print("\nℹ️  Análisis básico completado (IA no disponible)")

def main():
    """Función principal con argumentos de línea de comandos"""
    
    parser = argparse.ArgumentParser(
        description="Sistema de Captura y Análisis PCAP con IA",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  %(prog)s --capture 30                     # Captura 30s y analiza con IA
  %(prog)s --capture 60 --interface eth0    # Captura en eth0
  %(prog)s --capture 10 --no-ai            # Solo análisis básico
  %(prog)s --analyze captura.pcap           # Analiza archivo existente
  %(prog)s --list                          # Lista interfaces
  %(prog)s --setup                         # Configura sistema
        """
    )
    
    parser.add_argument("--capture", type=int, 
                       help="Segundos a capturar")
    parser.add_argument("--analyze", type=str,
                       help="Analizar archivo PCAP existente")
    parser.add_argument("--interface", default="lo",
                       help="Interfaz de red (default: lo)")
    parser.add_argument("--filter", default="",
                       help="Filtro BPF (ej: 'port 80')")
    parser.add_argument("--no-ai", action="store_true",
                       help="Desactivar análisis con IA")
    parser.add_argument("--list", action="store_true",
                       help="Listar interfaces disponibles")
    parser.add_argument("--setup", action="store_true",
                       help="Configurar sistema")
    
    args = parser.parse_args()
    
    # Listar interfaces
    if args.list:
        list_interfaces()
        return
    
    # Configurar sistema
    if args.setup:
        print("\n⚙️  CONFIGURACIÓN DEL SISTEMA")
        print("="*40)
        
        Config.setup_directories()
        
        print(f"\n📁 Directorios creados en:")
        print(f"   {Config.OUTPUT_DIR}")
        
        # Verificar dependencias
        print("\n🔍 Verificando dependencias...")
        
        try:
            import google.generativeai
            print("   ✅ google-generativeai instalado")
        except ImportError:
            print("   ❌ google-generativeai NO instalado")
            print("      Instala con: pip install google-generativeai")
        
        try:
            import pyshark
            print("   ✅ pyshark instalado")
        except ImportError:
            print("   ❌ pyshark NO instalado")
            print("      Instala con: pip install pyshark")
        
        # Verificar tshark
        import subprocess
        result = subprocess.run(['which', 'tshark'], capture_output=True, text=True)
        if result.returncode == 0:
            print(f"   ✅ tshark instalado en: {result.stdout.strip()}")
        else:
            print("   ❌ tshark NO instalado")
            print("      Instala con: sudo apt install tshark")
        
        # Verificar API Key
        if Config.GEMINI_API_KEY and Config.GEMINI_API_KEY != "TU_API_KEY_AQUI":
            print(f"   ✅ API Key configurada: {Config.GEMINI_API_KEY[:10]}...")
        else:
            print("   ❌ API Key NO configurada")
            print("      Obtén una en: https://makersuite.google.com/app/apikey")
            print("      Luego edita: analizador_pcap_ia/.env")
        
        print("\n✅ Configuración completada")
        return
    
    # Capturar y analizar
    if args.capture:
        capture_and_analyze(
            duration=args.capture,
            interface=args.interface,
            filter_str=args.filter,
            use_ai=not args.no_ai
        )
        return
    
    # Analizar archivo existente
    if args.analyze:
        analyze_existing_pcap(args.analyze, use_ai=not args.no_ai)
        return
    
    # Si no hay argumentos, mostrar ayuda
    parser.print_help()
    
    print("\n" + "="*60)
    print("💡 PRUEBA RÁPIDA:")
    print("   sudo python main_enhanced.py --capture 10")
    print("   sudo python main_enhanced.py --capture 30 --interface eth0")
    print("   python main_enhanced.py --analyze output/captures/tu_archivo.pcap")
    print("="*60)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n🛑 Programa interrumpido por el usuario")
    except Exception as e:
        print(f"\n❌ Error: {e}")