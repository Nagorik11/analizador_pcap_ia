#!/usr/bin/env python3
"""
Módulo de Preprocesamiento Avanzado de PCAPs
Convierte PCAPs binarios en datos estructurados para análisis
"""

import subprocess
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Optional
import pandas as pd
from collections import Counter
import warnings
warnings.filterwarnings('ignore')

class PCAPPreprocessor:
    """Preprocesador avanzado de archivos PCAP"""
    
    def __init__(self, pcap_file: Path):
        self.pcap_file = pcap_file
        self.summary = {}
        self.network_data = {}
        self.security_indicators = []
        
    def preprocess(self, max_packets: int = 1000) -> Dict:
        """
        Preprocesa el PCAP en 4 etapas:
        1. Extracción de metadatos básicos
        2. Análisis estadístico
        3. Detección de características de red
        4. Identificación de indicadores de seguridad
        """
        
        print(f"🔧 Preprocesando {self.pcap_file.name}...")
        
        if not self.pcap_file.exists():
            return {"error": "Archivo no encontrado"}
        
        # Etapa 1: Metadatos básicos
        self._extract_metadata()
        
        # Etapa 2: Análisis estadístico
        self._statistical_analysis(max_packets)
        
        # Etapa 3: Características de red
        self._network_features_extraction()
        
        # Etapa 4: Indicadores de seguridad
        self._security_indicators_detection()
        
        # Etapa 5: Preparación para IA
        self._prepare_for_ai_analysis()
        
        return {
            "metadata": self.summary,
            "network_data": self.network_data,
            "security_indicators": self.security_indicators,
            "ai_ready_data": self._get_ai_ready_format()
        }
    
    def _extract_metadata(self):
        """Etapa 1: Extrae metadatos básicos del PCAP"""
        
        self.summary = {
            "filename": self.pcap_file.name,
            "filepath": str(self.pcap_file),
            "size_bytes": self.pcap_file.stat().st_size,
            "size_mb": self.pcap_file.stat().st_size / (1024 * 1024),
            "last_modified": datetime.fromtimestamp(
                self.pcap_file.stat().st_mtime
            ).isoformat(),
            "preprocessing_time": datetime.now().isoformat()
        }
        
        # Información básica con capinfos (si está disponible)
        try:
            cmd = ['capinfos', '-M', '-c', '-u', str(self.pcap_file)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if ':' in line:
                        key, value = line.split(':', 1)
                        key = key.strip().lower().replace(' ', '_')
                        value = value.strip()
                        
                        if 'number_of_packets' in key:
                            self.summary['total_packets'] = value
                        elif 'file_size' in key:
                            self.summary['capinfos_size'] = value
                        elif 'capture_duration' in key:
                            self.summary['duration'] = value
        except:
            pass
    
    def _statistical_analysis(self, max_packets: int):
        """Etapa 2: Análisis estadístico del tráfico"""
        
        print("  📊 Realizando análisis estadístico...")
        
        # 2.1. Distribución temporal
        try:
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-T', 'fields', '-e', 'frame.time_relative',
                '-e', 'frame.len',
                '-c', str(max_packets)
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                times = []
                sizes = []
                
                for line in result.stdout.split('\n'):
                    if line and '\t' in line:
                        time_str, size_str = line.split('\t')
                        try:
                            times.append(float(time_str))
                            sizes.append(int(size_str))
                        except:
                            pass
                
                if times and sizes:
                    self.network_data['temporal_distribution'] = {
                        'time_intervals': times[:100],  # Muestra
                        'packet_sizes': sizes[:100],
                        'avg_packet_size': sum(sizes) / len(sizes) if sizes else 0,
                        'total_bytes': sum(sizes),
                        'duration_seconds': max(times) - min(times) if len(times) > 1 else 0
                    }
        except:
            pass
        
        # 2.2. Distribución por protocolo
        try:
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-z', 'io,phs',
                '-q'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                protocol_counter = Counter()
                lines = result.stdout.split('\n')
                
                for line in lines:
                    if 'frames:' in line.lower() and 'bytes:' in line.lower():
                        # Ejemplo: "Ethernet    frames:100 bytes:10000"
                        parts = line.strip().split()
                        if len(parts) >= 2:
                            protocol = parts[0]
                            if ':' not in protocol:  # Es un protocolo
                                protocol_counter[protocol] += 1
                
                self.network_data['protocol_distribution'] = dict(protocol_counter)
        except:
            pass
        
        # 2.3. Top conversaciones
        try:
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-z', 'conv,ip',
                '-q'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                conversations = []
                lines = result.stdout.split('\n')
                
                for line in lines:
                    if '<->' in line and 'Address' not in line:
                        # Ejemplo: "192.168.1.1:80  <-> 192.168.1.2:54321"
                        parts = line.split('<->')
                        if len(parts) == 2:
                            conv = {
                                'source': parts[0].strip(),
                                'destination': parts[1].strip(),
                                'raw': line.strip()
                            }
                            conversations.append(conv)
                
                self.network_data['top_conversations'] = conversations[:10]
        except:
            pass
    
    def _network_features_extraction(self):
        """Etapa 3: Extrae características específicas de red"""
        
        print("  🔗 Extrayendo características de red...")
        
        features = {
            'ports': {'tcp': [], 'udp': []},
            'ips': {'source': [], 'destination': []},
            'services': [],
            'dns_queries': [],
            'http_requests': []
        }
        
        # 3.1. Puertos únicos
        for proto in ['tcp', 'udp']:
            try:
                cmd = [
                    'tshark', '-r', str(self.pcap_file),
                    '-T', 'fields', '-e', f'{proto}.port',
                    '-Y', proto,
                    '-q'
                ]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                
                if result.returncode == 0:
                    ports = []
                    for line in result.stdout.split('\n'):
                        if line.strip():
                            try:
                                port = int(line.strip())
                                if port not in ports:
                                    ports.append(port)
                            except:
                                pass
                    
                    features['ports'][proto] = sorted(ports)[:20]  # Top 20
            except:
                pass
        
        # 3.2. IPs únicas
        for field in ['ip.src', 'ip.dst']:
            try:
                cmd = [
                    'tshark', '-r', str(self.pcap_file),
                    '-T', 'fields', '-e', field,
                    '-q'
                ]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
                
                if result.returncode == 0:
                    ips = []
                    for line in result.stdout.split('\n'):
                        ip = line.strip()
                        if ip and ip not in ips:
                            ips.append(ip)
                    
                    key = 'source' if 'src' in field else 'destination'
                    features['ips'][key] = ips[:20]  # Top 20
            except:
                pass
        
        # 3.3. Servicios detectados (por puerto común)
        common_services = {
            80: 'HTTP', 443: 'HTTPS', 53: 'DNS', 22: 'SSH',
            25: 'SMTP', 110: 'POP3', 143: 'IMAP', 21: 'FTP',
            23: 'Telnet', 3389: 'RDP', 5900: 'VNC', 3306: 'MySQL',
            5432: 'PostgreSQL', 27017: 'MongoDB', 6379: 'Redis'
        }
        
        detected_services = []
        for port_list in features['ports'].values():
            for port in port_list:
                if port in common_services:
                    detected_services.append({
                        'port': port,
                        'service': common_services[port]
                    })
        
        features['services'] = detected_services
        
        # 3.4. Consultas DNS
        try:
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-T', 'fields', '-e', 'dns.qry.name',
                '-Y', 'dns',
                '-q'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            
            if result.returncode == 0:
                queries = []
                for line in result.stdout.split('\n'):
                    domain = line.strip()
                    if domain and domain not in queries:
                        queries.append(domain)
                
                features['dns_queries'] = queries[:10]
        except:
            pass
        
        # 3.5. Peticiones HTTP
        try:
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-T', 'fields', '-e', 'http.request.method',
                '-e', 'http.request.uri',
                '-e', 'http.host',
                '-Y', 'http',
                '-q'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            
            if result.returncode == 0:
                http_requests = []
                for line in result.stdout.split('\n'):
                    if line and '\t' in line:
                        parts = line.split('\t')
                        if len(parts) >= 2:
                            request = {
                                'method': parts[0],
                                'uri': parts[1] if len(parts) > 1 else '',
                                'host': parts[2] if len(parts) > 2 else ''
                            }
                            http_requests.append(request)
                
                features['http_requests'] = http_requests[:10]
        except:
            pass
        
        self.network_data['features'] = features
    
    def _security_indicators_detection(self):
        """Etapa 4: Detección de indicadores de seguridad"""
        
        print("  🛡️  Detectando indicadores de seguridad...")
        
        # Lista de indicadores a verificar
        indicators = [
            # Puertos sospechosos
            {"type": "suspicious_port", "ports": [4444, 31337, 6667, 1337]},
            
            # Puertos de administración expuestos
            {"type": "exposed_admin_port", "ports": [22, 23, 3389, 5900, 8080]},
            
            # Protocolos inseguros
            {"type": "insecure_protocol", "protocols": ["TELNET", "FTP", "HTTP"]},
            
            # Patrones de escaneo
            {"type": "scan_pattern", "patterns": [
                "many_syn_no_ack", "multiple_ports_same_ip"
            ]},
            
            # DNS sospechoso
            {"type": "suspicious_dns", "domains": [
                ".tk", ".xyz", ".top", ".gq", ".ml", ".cc"
            ]}
        ]
        
        # Verificar cada indicador
        for indicator in indicators:
            if indicator["type"] == "suspicious_port":
                for port in indicator["ports"]:
                    if self._check_port_activity(port):
                        self.security_indicators.append({
                            "type": "SUSPICIOUS_PORT",
                            "severity": "MEDIUM",
                            "message": f"Actividad en puerto sospechoso {port}",
                            "port": port,
                            "timestamp": datetime.now().isoformat()
                        })
            
            elif indicator["type"] == "exposed_admin_port":
                for port in indicator["ports"]:
                    if self._check_port_activity(port):
                        self.security_indicators.append({
                            "type": "EXPOSED_ADMIN_PORT",
                            "severity": "HIGH",
                            "message": f"Puerto de administración {port} expuesto",
                            "port": port,
                            "timestamp": datetime.now().isoformat()
                        })
            
            elif indicator["type"] == "insecure_protocol":
                # Verificar si hay tráfico HTTP (sin S)
                if self._check_protocol_activity("HTTP") and not self._check_protocol_activity("HTTPS"):
                    self.security_indicators.append({
                        "type": "INSECURE_PROTOCOL",
                        "severity": "MEDIUM",
                        "message": "Tráfico HTTP detectado (no cifrado)",
                        "protocol": "HTTP",
                        "timestamp": datetime.now().isoformat()
                    })
            
            elif indicator["type"] == "suspicious_dns":
                dns_queries = self.network_data.get('features', {}).get('dns_queries', [])
                for domain in dns_queries:
                    for suspicious_tld in indicator["domains"]:
                        if suspicious_tld in domain:
                            self.security_indicators.append({
                                "type": "SUSPICIOUS_DNS",
                                "severity": "LOW",
                                "message": f"Consulta DNS a dominio sospechoso: {domain}",
                                "domain": domain,
                                "timestamp": datetime.now().isoformat()
                            })
                            break
        
        # Verificar actividad inusual (múltiples puertos desde misma IP)
        if self._check_scan_pattern():
            self.security_indicators.append({
                "type": "POSSIBLE_SCAN",
                "severity": "HIGH",
                "message": "Posible escaneo de puertos detectado",
                "timestamp": datetime.now().isoformat()
            })
    
    def _check_port_activity(self, port: int) -> bool:
        """Verifica actividad en un puerto específico"""
        try:
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-Y', f'tcp.port == {port} or udp.port == {port}',
                '-q', '-z', 'io,stat,0'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'frames' in line and '|' in line:
                        parts = line.split('|')
                        if len(parts) > 1 and parts[1].strip().isdigit():
                            return int(parts[1].strip()) > 0
        except:
            pass
        
        return False
    
    def _check_protocol_activity(self, protocol: str) -> bool:
        """Verifica actividad de un protocolo específico"""
        try:
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-Y', protocol.lower(),
                '-q', '-z', 'io,stat,0'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'frames' in line and '|' in line:
                        parts = line.split('|')
                        if len(parts) > 1 and parts[1].strip().isdigit():
                            return int(parts[1].strip()) > 0
        except:
            pass
        
        return False
    
    def _check_scan_pattern(self) -> bool:
        """Verifica patrones de escaneo"""
        try:
            # Contar puertos únicos por IP fuente
            cmd = [
                'tshark', '-r', str(self.pcap_file),
                '-T', 'fields', '-e', 'ip.src', '-e', 'tcp.dstport',
                '-Y', 'tcp',
                '-q'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            
            if result.returncode == 0:
                ip_port_counts = {}
                for line in result.stdout.split('\n'):
                    if line and '\t' in line:
                        ip, port = line.split('\t')
                        if ip and port:
                            if ip not in ip_port_counts:
                                ip_port_counts[ip] = set()
                            ip_port_counts[ip].add(port)
                
                # Si una IP accede a más de 10 puertos, posible escaneo
                for ip, ports in ip_port_counts.items():
                    if len(ports) > 10:
                        return True
        except:
            pass
        
        return False
    
    def _prepare_for_ai_analysis(self):
        """Etapa 5: Prepara datos optimizados para análisis con IA"""
        
        print("  🤖 Preparando datos para análisis con IA...")
        
        # Resumen ejecutivo para IA
        ai_summary = {
            "capture_overview": {
                "file": self.summary.get("filename", "unknown"),
                "size_mb": round(self.summary.get("size_mb", 0), 2),
                "estimated_packets": self.summary.get("total_packets", "unknown"),
                "duration": self.network_data.get('temporal_distribution', {}).get('duration_seconds', 0)
            },
            
            "traffic_profile": {
                "main_protocols": list(self.network_data.get('protocol_distribution', {}).keys())[:5],
                "traffic_intensity": "BAJA" if self.summary.get('size_mb', 0) < 1 else 
                                    "MEDIA" if self.summary.get('size_mb', 0) < 10 else 
                                    "ALTA",
                "avg_packet_size": self.network_data.get('temporal_distribution', {}).get('avg_packet_size', 0)
            },
            
            "network_characteristics": {
                "unique_ips": len(set(
                    self.network_data.get('features', {}).get('ips', {}).get('source', []) +
                    self.network_data.get('features', {}).get('ips', {}).get('destination', [])
                )),
                "services_detected": [s['service'] for s in 
                    self.network_data.get('features', {}).get('services', [])],
                "dns_activity": bool(self.network_data.get('features', {}).get('dns_queries', [])),
                "http_activity": bool(self.network_data.get('features', {}).get('http_requests', []))
            },
            
            "security_assessment": {
                "total_alerts": len(self.security_indicators),
                "critical_alerts": len([a for a in self.security_indicators 
                                      if a.get('severity') == 'HIGH']),
                "alert_types": list(set([a.get('type') for a in self.security_indicators])),
                "risk_score": self._calculate_risk_score()
            }
        }
        
        self.summary['ai_ready_summary'] = ai_summary
    
    def _calculate_risk_score(self) -> int:
        """Calcula un score de riesgo basado en los indicadores"""
        score = 0
        
        for indicator in self.security_indicators:
            severity = indicator.get('severity', 'LOW')
            if severity == 'HIGH':
                score += 10
            elif severity == 'MEDIUM':
                score += 5
            elif severity == 'LOW':
                score += 2
        
        # Normalizar a 0-100
        return min(score, 100)
    
    def _get_ai_ready_format(self) -> str:
        """Formatea los datos para enviar a la IA"""
        
        overview = self.summary.get('ai_ready_summary', {})
        
        ai_text = f"""
INFORME DE PREPROCESAMIENTO PCAP
================================

📁 CAPTURA:
• Archivo: {overview.get('capture_overview', {}).get('file', 'N/A')}
• Tamaño: {overview.get('capture_overview', {}).get('size_mb', 0)} MB
• Duración: {overview.get('capture_overview', {}).get('duration', 0):.1f} segundos

📊 PERFIL DE TRÁFICO:
• Intensidad: {overview.get('traffic_profile', {}).get('traffic_intensity', 'N/A')}
• Protocolos principales: {', '.join(overview.get('traffic_profile', {}).get('main_protocols', []))}
• Tamaño promedio paquete: {overview.get('traffic_profile', {}).get('avg_packet_size', 0):.0f} bytes

🔗 CARACTERÍSTICAS DE RED:
• IPs únicas: {overview.get('network_characteristics', {}).get('unique_ips', 0)}
• Servicios: {', '.join(overview.get('network_characteristics', {}).get('services_detected', [])) or 'Ninguno'}
• Actividad DNS: {'✅ Sí' if overview.get('network_characteristics', {}).get('dns_activity') else '❌ No'}
• Actividad HTTP: {'✅ Sí' if overview.get('network_characteristics', {}).get('http_activity') else '❌ No'}

🛡️ EVALUACIÓN DE SEGURIDAD:
• Alertas totales: {overview.get('security_assessment', {}).get('total_alerts', 0)}
• Alertas críticas: {overview.get('security_assessment', {}).get('critical_alerts', 0)}
• Score de riesgo: {overview.get('security_assessment', {}).get('risk_score', 0)}/100

🚨 INDICADORES DE SEGURIDAD DETECTADOS:
"""
        
        if self.security_indicators:
            for indicator in self.security_indicators[:5]:  # Mostrar solo 5
                severity_icon = "🔴" if indicator.get('severity') == 'HIGH' else \
                               "🟠" if indicator.get('severity') == 'MEDIUM' else "🟡"
                ai_text += f"• {severity_icon} {indicator.get('message')}\n"
        else:
            ai_text += "• ✅ No se detectaron indicadores de seguridad\n"
        
        # Añadir datos detallados si están disponibles
        if self.network_data.get('top_conversations'):
            ai_text += "\n🔗 CONVERSACIONES PRINCIPALES:\n"
            for conv in self.network_data['top_conversations'][:3]:
                ai_text += f"• {conv.get('raw', '')}\n"
        
        return ai_text.strip()

# Función de conveniencia
def preprocess_pcap(pcap_path: str) -> Dict:
    """Preprocesa un archivo PCAP y devuelve datos estructurados"""
    
    pcap_file = Path(pcap_path)
    
    if not pcap_file.exists():
        return {"error": f"Archivo no encontrado: {pcap_path}"}
    
    print(f"\n🔧 INICIANDO PREPROCESAMIENTO AVANZADO")
    print("="*50)
    
    processor = PCAPPreprocessor(pcap_file)
    result = processor.preprocess()
    
    print(f"\n✅ PREPROCESAMIENTO COMPLETADO")
    print(f"📊 Metadatos extraídos: {len(result.get('metadata', {}))} campos")
    print(f"🔗 Características de red: {len(result.get('network_data', {}))} categorías")
    print(f"🛡️ Indicadores de seguridad: {len(result.get('security_indicators', []))} detectados")
    
    return result