#!/usr/bin/env python3
"""
Capturador PCAP SIMPLE - Versión que funciona sin problemas
"""

import os
import sys
import time
import subprocess
import argparse
from datetime import datetime
from pathlib import Path

# Añadir el directorio padre al path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Importación segura
try:
    from config.settings import Config
    Config.setup_directories()
except ImportError:
    # Configuración de respaldo
    class Config:
        BASE_DIR = Path(__file__).parent.parent
        OUTPUT_DIR = BASE_DIR / "output"
        CAPTURES_DIR = OUTPUT_DIR / "captures"
        REPORTS_DIR = OUTPUT_DIR / "reports"
        
        @staticmethod
        def setup():
            for dir_path in [Config.CAPTURES_DIR, Config.REPORTS_DIR]:
                dir_path.mkdir(parents=True, exist_ok=True)
    
    Config.setup()

class SimplePCAPCapture:
    """Captura PCAP de forma simple y confiable"""
    
    def __init__(self, interface="lo"):
        self.interface = interface
        self.output_dir = Config.CAPTURES_DIR
        
    def capture(self, duration=30, filter_str=""):
        """Captura tráfico por X segundos usando tshark"""
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"capture_{timestamp}.pcap"
        output_file = self.output_dir / filename
        
        print(f"\n🎯 Iniciando captura...")
        print(f"   Interface: {self.interface}")
        print(f"   Duración: {duration} segundos")
        print(f"   Filtro: {filter_str or 'Ninguno'}")
        print(f"   Archivo: {output_file}")
        
        # Comando tshark básico
        cmd = [
            'tshark',
            '-i', self.interface,
            '-a', f'duration:{duration}',
            '-w', str(output_file),
            '-q'  # Modo silencioso
        ]
        
        if filter_str:
            cmd.extend(['-f', filter_str])
        
        try:
            print(f"\n📡 Ejecutando: {' '.join(cmd)}")
            print("⏳ Capturando... (presiona Ctrl+C para cancelar)")
            
            process = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=duration + 5
            )
            
            if process.returncode == 0:
                print(f"\n✅ Captura completada!")
                print(f"📁 Archivo: {output_file}")
                
                # Verificar que el archivo existe y tiene contenido
                if output_file.exists() and output_file.stat().st_size > 0:
                    print(f"📊 Tamaño: {output_file.stat().st_size / 1024:.2f} KB")
                    return output_file
                else:
                    print("⚠️  Archivo creado pero está vacío")
                    return None
            else:
                print(f"\n❌ Error en captura:")
                if process.stderr:
                    print(f"   {process.stderr}")
                return None
                
        except subprocess.TimeoutExpired:
            print("\n✅ Captura finalizada por timeout")
            if output_file.exists():
                return output_file
            return None
            
        except FileNotFoundError:
            print("\n❌ tshark no encontrado. Instala con:")
            print("   sudo apt install tshark  # Debian/Ubuntu/Kali")
            print("   sudo yum install wireshark  # RHEL/CentOS")
            return None
            
        except KeyboardInterrupt:
            print("\n🛑 Captura cancelada por usuario")
            return None
            
        except Exception as e:
            print(f"\n❌ Error inesperado: {e}")
            return None
    
    def analyze_basic(self, pcap_file):
        """Análisis básico del PCAP capturado"""
        
        if not pcap_file or not pcap_file.exists():
            print("❌ Archivo PCAP no encontrado")
            return
        
        print(f"\n🔍 Analizando {pcap_file.name}...")
        
        # 1. Estadísticas básicas
        stats_cmd = ['tshark', '-r', str(pcap_file), '-z', 'io,stat,1', '-q']
        
        try:
            result = subprocess.run(stats_cmd, capture_output=True, text=True)
            
            if result.returncode == 0 and result.stdout:
                print("\n📊 ESTADÍSTICAS DE CAPTURA:")
                print("-" * 50)
                
                # Parsear salida simple
                lines = result.stdout.split('\n')
                for line in lines[:20]:  # Mostrar primeras 20 líneas
                    if line.strip():
                        print(f"  {line}")
            
            # 2. Resumen de protocolos
            print("\n📋 PROTOCOLOS DETECTADOS:")
            print("-" * 50)
            
            proto_cmd = ['tshark', '-r', str(pcap_file), '-q', '-z', 'io,phs']
            proto_result = subprocess.run(proto_cmd, capture_output=True, text=True)
            
            if proto_result.returncode == 0 and proto_result.stdout:
                # Extraer líneas con información de protocolos
                for line in proto_result.stdout.split('\n'):
                    if 'Protocol' in line or 'protocol' in line.lower():
                        print(f"  {line}")
                    elif 'Frame' in line and 'frames' in line.lower():
                        print(f"  {line}")
            
            # 3. Información de conexiones
            print("\n🔗 CONEXIONES DETECTADAS (primeras 10):")
            print("-" * 50)
            
            conn_cmd = [
                'tshark', '-r', str(pcap_file), 
                '-T', 'fields',
                '-e', 'ip.src',
                '-e', 'ip.dst',
                '-e', 'tcp.srcport',
                '-e', 'tcp.dstport',
                '-e', 'frame.protocols',
                '-Y', 'ip'
            ]
            
            conn_result = subprocess.run(conn_cmd, capture_output=True, text=True)
            
            if conn_result.returncode == 0 and conn_result.stdout:
                connections = []
                for line in conn_result.stdout.split('\n'):
                    if line.strip():
                        parts = line.split('\t')
                        if len(parts) >= 2:
                            src_ip, dst_ip = parts[0], parts[1]
                            if src_ip and dst_ip:
                                conn = f"{src_ip} -> {dst_ip}"
                                if conn not in connections:
                                    connections.append(conn)
                
                for i, conn in enumerate(connections[:10]):
                    print(f"  {i+1}. {conn}")
            
            # 4. Buscar posibles alertas
            print("\n⚠️  POSIBLES ALERTAS DE SEGURIDAD:")
            print("-" * 50)
            
            alertas = []
            
            # Buscar puertos sospechosos
            suspicious_ports = [4444, 31337, 6667, 23, 21, 22]
            for port in suspicious_ports:
                check_cmd = [
                    'tshark', '-r', str(pcap_file),
                    '-Y', f'tcp.port == {port} or udp.port == {port}',
                    '-q'
                ]
                check_result = subprocess.run(check_cmd, capture_output=True, text=True)
                if check_result.stdout and "packets" in check_result.stdout:
                    alertas.append(f"Tráfico en puerto sospechoso {port}")
            
            if alertas:
                for alerta in alertas:
                    print(f"  ⚠ {alerta}")
            else:
                print("  ✅ No se detectaron alertas obvias")
            
            print("\n" + "="*50)
            print("🎉 ANÁLISIS COMPLETADO")
            print(f"📁 PCAP: {pcap_file}")
            
        except Exception as e:
            print(f"❌ Error en análisis: {e}")

def list_interfaces():
    """Lista interfaces de red disponibles"""
    
    print("\n📡 INTERFACES DE RED DISPONIBLES:")
    print("-" * 50)
    
    try:
        # Método 1: ip command (Linux)
        result = subprocess.run(['ip', 'link', 'show'], 
                              capture_output=True, text=True)
        
        if result.returncode == 0:
            lines = result.stdout.split('\n')
            interface_count = 0
            
            for line in lines:
                if ':' in line and 'LOOPBACK' not in line:
                    parts = line.split(':')
                    if len(parts) > 1:
                        iface_name = parts[1].strip().split(' ')[0]
                        if iface_name:
                            interface_count += 1
                            status = "✅ UP" if 'UP' in line else "❌ DOWN"
                            print(f"  {interface_count}. {iface_name} {status}")
            
            if interface_count == 0:
                print("  No se encontraron interfaces (excepto loopback)")
        
        else:
            # Método 2: ifconfig (legacy)
            result = subprocess.run(['ifconfig', '-a'], 
                                  capture_output=True, text=True)
            if result.returncode == 0:
                interfaces = []
                current_iface = None
                
                for line in result.stdout.split('\n'):
                    if line and not line.startswith(' '):
                        iface_name = line.split(':')[0]
                        if iface_name and iface_name != 'lo':
                            interfaces.append(iface_name)
                
                for i, iface in enumerate(interfaces):
                    print(f"  {i+1}. {iface}")
            
            else:
                print("  No se pudieron listar interfaces automáticamente")
                print("  Interfaces comunes: eth0, wlan0, enp0s3, lo")
    
    except Exception as e:
        print(f"  Error: {e}")
        print("\n💡 Puedes usar estos comandos manualmente:")
        print("   ip link show")
        print("   ifconfig -a")
        print("   netstat -i")

def main():
    """Función principal"""
    
    parser = argparse.ArgumentParser(
        description="Capturador PCAP Simple",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos:
  sudo python main_simple.py --capture 30
  sudo python main_simple.py --capture 60 --interface eth0
  sudo python main_simple.py --capture 10 --filter "port 80"
  python main_simple.py --list
        """
    )
    
    parser.add_argument("--capture", type=int, 
                       help="Segundos a capturar (ej: 30)")
    parser.add_argument("--interface", default="lo",
                       help="Interfaz de red (default: lo)")
    parser.add_argument("--filter", default="",
                       help="Filtro BPF (ej: 'port 80 or port 443')")
    parser.add_argument("--list", action="store_true",
                       help="Listar interfaces disponibles")
    
    args = parser.parse_args()
    
    print("="*60)
    print("🎯 CAPTURADOR PCAP SIMPLE")
    print("="*60)
    
    # Listar interfaces
    if args.list:
        list_interfaces()
        return
    
    # Capturar
    if args.capture:
        # Verificar permisos en Linux
        if os.name == 'posix' and os.geteuid() != 0:
            print("\n⚠️  ADVERTENCIA: Se recomienda ejecutar con sudo")
            print("   Ejemplo: sudo python main_simple.py --capture 60")
            respuesta = input("   ¿Continuar de todos modos? (s/n): ")
            if respuesta.lower() != 's':
                return
        
        # Crear capturador
        capturador = SimplePCAPCapture(args.interface)
        
        # Realizar captura
        pcap_file = capturador.capture(args.capture, args.filter)
        
        # Analizar si se capturó algo
        if pcap_file:
            capturador.analyze_basic(pcap_file)
        else:
            print("\n❌ No se pudo crear el archivo PCAP")
            print("💡 Posibles soluciones:")
            print("   1. Usa sudo para permisos de captura")
            print("   2. Verifica que la interfaz exista")
            print("   3. Prueba con interfaz 'lo' para test")
            print("   4. Asegúrate de tener tshark instalado")
        
        return
    
    # Si no hay argumentos
    parser.print_help()
    print("\n📌 EJEMPLOS RÁPIDOS:")
    print("  sudo python main_simple.py --capture 10")
    print("  sudo python main_simple.py --capture 30 --interface lo")
    print("  python main_simple.py --list")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n🛑 Programa interrumpido por el usuario")
    except Exception as e:
        print(f"\n❌ Error fatal: {e}")