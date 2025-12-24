import pyshark
from scapy.all import *
import pandas as pd
from collections import Counter
import json
from typing import Dict, List, Tuple, Optional
from datetime import datetime
import ipaddress
import socket
from config.settings import Config

class PCAPProcessor:
    """Procesador avanzado de archivos PCAP"""
    
    def __init__(self, pcap_file: str):
        self.pcap_file = pcap_file
        self.capture = None
        self.summary = {}
        self.detailed_data = []
        self.alerts = []
        
    def process(self, max_packets: int = Config.MAX_PACKETS) -> Dict:
        """Procesa el archivo PCAP y extrae información estructurada"""
        
        print(f"🔍 Procesando {self.pcap_file}...")
        
        try:
            # Método 1: Usando pyshark para análisis detallado
            self._process_with_pyshark(max_packets)
            
            # Método 2: Usando scapy para análisis estadístico
            self._process_with_scapy()
            
            # Análisis de seguridad
            self._perform_security_analysis()
            
            # Generar resumen ejecutivo
            self._generate_executive_summary()
            
            return {
                "summary": self.summary,
                "detailed_data": self.detailed_data[:100],  # Limitamos para el reporte
                "alerts": self.alerts,
                "statistics": self._generate_statistics(),
                "timeline": self._generate_timeline(),
                "network_graph": self._generate_network_graph()
            }
            
        except Exception as e:
            return {"error": str(e), "file": self.pcap_file}
    
    def _process_with_pyshark(self, max_packets: int):
        """Procesa el PCAP con pyshark para información detallada"""
        
        # Configuración optimizada para rendimiento
        capture_params = {
            'keep_packets': False,  # No mantener paquetes en memoria
            'input_file': self.pcap_file,
            'use_json': True,  # Salida en formato JSON
            'include_raw': False
        }
        
        try:
            self.capture = pyshark.FileCapture(
                self.pcap_file,
                display_filter='',
                keep_packets=False,
                use_json=True
            )
            
            protocol_counter = Counter()
            ip_conversations = {}
            packet_details = []
            
            for i, packet in enumerate(self.capture):
                if i >= max_packets:
                    break
                
                packet_info = self._extract_packet_info(packet, i)
                packet_details.append(packet_info)
                
                # Contar protocolos
                if hasattr(packet, 'highest_layer'):
                    protocol_counter[packet.highest_layer] += 1
                
                # Registrar conversaciones
                if hasattr(packet, 'ip'):
                    conv_key = f"{packet.ip.src}->{packet.ip.dst}"
                    ip_conversations[conv_key] = ip_conversations.get(conv_key, 0) + 1
                
                # Buscar anomalías
                self._check_for_anomalies(packet, i)
            
            self.detailed_data = packet_details
            self.summary['protocol_distribution'] = dict(protocol_counter)
            self.summary['top_conversations'] = dict(
                Counter(ip_conversations).most_common(10)
            )
            self.summary['total_packets_processed'] = len(packet_details)
            
        finally:
            if self.capture:
                self.capture.close()
    
    def _process_with_scapy(self):
        """Usa scapy para análisis estadístico rápido"""
        try:
            packets = rdpcap(self.pcap_file, count=1000)  # Muestra de 1000 paquetes
            
            # Estadísticas básicas
            self.summary['scapy_stats'] = {
                'total_packets': len(packets),
                'unique_src_ips': len(set(p.src for p in packets if hasattr(p, 'src'))),
                'unique_dst_ips': len(set(p.dst for p in packets if hasattr(p, 'dst'))),
                'avg_packet_size': sum(len(p) for p in packets) / len(packets) if packets else 0
            }
            
            # Distribución por protocolo (scapy)
            proto_dist = Counter()
            for pkt in packets:
                proto_dist[pkt.name] += 1
            self.summary['scapy_protocols'] = dict(proto_dist.most_common(10))
            
        except Exception as e:
            print(f"⚠️ Scapy analysis skipped: {e}")
    
    def _extract_packet_info(self, packet, index: int) -> Dict:
        """Extrae información estructurada de un paquete"""
        info = {
            'index': index,
            'timestamp': str(packet.sniff_time),
            'frame_len': int(packet.length) if hasattr(packet, 'length') else 0
        }
        
        # Información de capa de red
        if hasattr(packet, 'ip'):
            info.update({
                'src_ip': packet.ip.src,
                'dst_ip': packet.ip.dst,
                'protocol': packet.highest_layer if hasattr(packet, 'highest_layer') else 'Unknown',
                'ttl': int(packet.ip.ttl) if hasattr(packet.ip, 'ttl') else None
            })
        
        # Información de capa de transporte
        if hasattr(packet, 'tcp'):
            info.update({
                'src_port': int(packet.tcp.srcport),
                'dst_port': int(packet.tcp.dstport),
                'flags': str(packet.tcp.flags) if hasattr(packet.tcp, 'flags') else None
            })
        elif hasattr(packet, 'udp'):
            info.update({
                'src_port': int(packet.udp.srcport),
                'dst_port': int(packet.udp.dstport)
            })
        
        # Información específica de aplicación
        if hasattr(packet, 'http'):
            info['http_info'] = {
                'method': packet.http.request_method if hasattr(packet.http, 'request_method') else None,
                'host': packet.http.host if hasattr(packet.http, 'host') else None,
                'uri': packet.http.request_uri if hasattr(packet.http, 'request_uri') else None
            }
        
        if hasattr(packet, 'dns'):
            info['dns_info'] = {
                'query': packet.dns.qry_name if hasattr(packet.dns, 'qry_name') else None,
                'type': packet.dns.qry_type if hasattr(packet.dns, 'qry_type') else None
            }
        
        return info
    
    def _check_for_anomalies(self, packet, packet_index: int):
        """Detecta posibles actividades maliciosas"""
        
        # 1. Puertos sospechosos
        if hasattr(packet, 'tcp'):
            dst_port = int(packet.tcp.dstport)
            if dst_port in Config.SUSPICIOUS_PORTS:
                self.alerts.append({
                    'type': 'SUSPICIOUS_PORT',
                    'severity': 'HIGH',
                    'packet': packet_index,
                    'message': f'Conexión a puerto sospechoso {dst_port}',
                    'src': packet.ip.src if hasattr(packet, 'ip') else 'Unknown',
                    'dst': packet.ip.dst if hasattr(packet, 'ip') else 'Unknown'
                })
        
        # 2. Tráfico DNS a dominios maliciosos conocidos
        if hasattr(packet, 'dns') and hasattr(packet.dns, 'qry_name'):
            domain = packet.dns.qry_name.lower()
            for malware_domain in Config.KNOWN_MALWARE_DOMAINS:
                if malware_domain in domain:
                    self.alerts.append({
                        'type': 'MALWARE_DNS_QUERY',
                        'severity': 'CRITICAL',
                        'packet': packet_index,
                        'message': f'Consulta DNS a dominio de malware: {domain}',
                        'domain': domain
                    })
        
        # 3. Múltiples intentos de conexión (Detección básica de escaneo)
        if hasattr(packet, 'tcp') and hasattr(packet.tcp, 'flags'):
            flags = str(packet.tcp.flags)
            if 'R' in flags or 'F' in flags:  # Reset o Fin
                self.alerts.append({
                    'type': 'CONNECTION_RESET',
                    'severity': 'MEDIUM',
                    'packet': packet_index,
                    'message': 'Conexión TCP reseteada/terminada',
                    'flags': flags
                })
    
    def _perform_security_analysis(self):
        """Análisis de seguridad más profundo"""
        
        # Análisis de frecuencia de conexiones
        src_ip_counter = Counter()
        for packet in self.detailed_data:
            if 'src_ip' in packet:
                src_ip_counter[packet['src_ip']] += 1
        
        # Detectar IPs con demasiadas conexiones (posible escaneo)
        for ip, count in src_ip_counter.most_common(5):
            if count > 100:  # Umbral arbitrario
                self.alerts.append({
                    'type': 'POSSIBLE_PORT_SCAN',
                    'severity': 'HIGH',
                    'message': f'IP {ip} realizó {count} conexiones (posible escaneo)',
                    'ip': ip,
                    'connection_count': count
                })
    
    def _generate_statistics(self) -> Dict:
        """Genera estadísticas detalladas"""
        if not self.detailed_data:
            return {}
        
        df = pd.DataFrame(self.detailed_data)
        
        stats = {
            'general': {
                'total_packets': len(df),
                'unique_src_ips': df['src_ip'].nunique() if 'src_ip' in df.columns else 0,
                'unique_dst_ips': df['dst_ip'].nunique() if 'dst_ip' in df.columns else 0,
                'unique_ports': df['dst_port'].nunique() if 'dst_port' in df.columns else 0
            },
            'time_based': {
                'duration_seconds': self._calculate_capture_duration(df),
                'packets_per_second': len(df) / self._calculate_capture_duration(df) if self._calculate_capture_duration(df) > 0 else 0
            }
        }
        
        return stats
    
    def _calculate_capture_duration(self, df: pd.DataFrame) -> float:
        """Calcula la duración total de la captura"""
        if 'timestamp' not in df.columns or len(df) < 2:
            return 0
        
        try:
            df['timestamp_dt'] = pd.to_datetime(df['timestamp'])
            duration = (df['timestamp_dt'].max() - df['timestamp_dt'].min()).total_seconds()
            return max(duration, 0)
        except:
            return 0
    
    def _generate_timeline(self) -> List[Dict]:
        """Genera línea de tiempo de eventos importantes"""
        timeline = []
        
        for alert in self.alerts[:20]:  # Limitamos a 20 eventos
            timeline.append({
                'time': alert.get('timestamp', 'N/A'),
                'event': alert['type'],
                'severity': alert['severity'],
                'description': alert['message']
            })
        
        return timeline
    
    def _generate_network_graph(self) -> Dict:
        """Genera datos para visualización de red"""
        nodes = set()
        edges = []
        
        for packet in self.detailed_data[:100]:  # Muestra para el gráfico
            if 'src_ip' in packet and 'dst_ip' in packet:
                nodes.add(packet['src_ip'])
                nodes.add(packet['dst_ip'])
                
                edges.append({
                    'source': packet['src_ip'],
                    'target': packet['dst_ip'],
                    'protocol': packet.get('protocol', 'Unknown'),
                    'port': packet.get('dst_port', 0)
                })
        
        return {
            'nodes': list(nodes),
            'edges': edges[:50]  # Limitamos para claridad
        }
    
    def _generate_executive_summary(self):
        """Genera un resumen ejecutivo del análisis"""
        
        critical_alerts = len([a for a in self.alerts if a['severity'] in ['HIGH', 'CRITICAL']])
        
        self.summary['executive_summary'] = {
            'filename': self.pcap_file,
            'analysis_date': datetime.now().isoformat(),
            'total_alerts': len(self.alerts),
            'critical_alerts': critical_alerts,
            'top_protocols': list(self.summary.get('protocol_distribution', {}).keys())[:5],
            'main_findings': self._summarize_findings(),
            'recommended_actions': self._generate_recommendations()
        }
    
    def _summarize_findings(self) -> List[str]:
        """Resume los hallazgos principales"""
        findings = []
        
        if self.alerts:
            # Agrupar por tipo
            alert_types = Counter([a['type'] for a in self.alerts])
            for alert_type, count in alert_types.most_common(3):
                findings.append(f"{count} eventos de tipo '{alert_type}'")
        
        return findings
    
    def _generate_recommendations(self) -> List[str]:
        """Genera recomendaciones basadas en los hallazgos"""
        recommendations = [
            "1. Revisar logs del firewall para correlacionar eventos",
            "2. Actualizar firmas de IDS/IPS",
            "3. Considerar segmentación de red para recursos críticos"
        ]
        
        if any(a['type'] == 'MALWARE_DNS_QUERY' for a in self.alerts):
            recommendations.append("4. Bloquear dominios maliciosos en el DNS interno")
        
        if any(a['type'] == 'POSSIBLE_PORT_SCAN' for a in self.alerts):
            recommendations.append("5. Implementar rate limiting para conexiones entrantes")
        
        return recommendations