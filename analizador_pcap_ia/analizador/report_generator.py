"""
Generador de reportes en múltiples formatos
"""

import json
import html
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any
from config.settings import Config
import pandas as pd

class ReportGenerator:
    """Genera reportes en diferentes formatos a partir del análisis"""
    
    def __init__(self, pcap_data: Dict, gemini_analysis: Dict):
        self.pcap_data = pcap_data
        self.gemini_analysis = gemini_analysis
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_dir = Config.OUTPUT_DIR / "reports" / self.timestamp
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
    def generate_text_report(self) -> str:
        """Genera un reporte detallado en texto plano"""
        
        filename = self.output_dir / f"reporte_{self.timestamp}.txt"
        
        report_lines = [
            "=" * 80,
            f"INFORME DE ANÁLISIS DE PCAP - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "=" * 80,
            "\n"
        ]
        
        # 1. Información básica
        report_lines.extend(self._generate_basic_info())
        
        # 2. Estadísticas
        report_lines.extend(self._generate_statistics())
        
        # 3. Alertas de seguridad
        report_lines.extend(self._generate_security_alerts())
        
        # 4. Análisis de Gemini
        report_lines.extend(self._generate_gemini_analysis())
        
        # 5. Recomendaciones
        report_lines.extend(self._generate_recommendations())
        
        # 6. Apéndice técnico
        report_lines.extend(self._generate_technical_appendix())
        
        report_content = "\n".join(report_lines)
        
        # Guardar archivo
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(report_content)
        
        print(f"📝 Reporte texto generado: {filename}")
        return str(filename)
    
    def generate_json_report(self) -> str:
        """Genera un reporte estructurado en JSON"""
        
        filename = self.output_dir / f"reporte_{self.timestamp}.json"
        
        report_data = {
            "metadata": {
                "timestamp": self.timestamp,
                "filename": self.pcap_data.get('summary', {}).get('executive_summary', {}).get('filename', 'Unknown'),
                "tool_version": "1.0.0",
                "analysis_duration": "N/A"
            },
            "summary": self.pcap_data.get('summary', {}),
            "statistics": self.pcap_data.get('statistics', {}),
            "alerts": self.pcap_data.get('alerts', []),
            "gemini_analysis": self.gemini_analysis,
            "timeline": self.pcap_data.get('timeline', []),
            "network_insights": self._extract_network_insights(),
            "iocs": self._extract_iocs()
        }
        
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False)
        
        print(f"📊 Reporte JSON generado: {filename}")
        return str(filename)
    
    def generate_html_report(self) -> str:
        """Genera un reporte visual en HTML"""
        
        filename = self.output_dir / f"reporte_{self.timestamp}.html"
        
        html_content = f'''
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reporte de Análisis PCAP - {self.timestamp}</title>
    <style>
        body {{
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background-color: #f5f5f5;
        }}
        .header {{
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            border-radius: 10px;
            margin-bottom: 30px;
            box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }}
        .section {{
            background: white;
            padding: 25px;
            margin-bottom: 25px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.05);
        }}
        .alert-critical {{ background-color: #fee; border-left: 5px solid #f00; }}
        .alert-high {{ background-color: #ffe; border-left: 5px solid #ff9900; }}
        .alert-medium {{ background-color: #eff; border-left: 5px solid #0099ff; }}
        .alert-low {{ background-color: #efe; border-left: 5px solid #00cc00; }}
        .stat-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }}
        .stat-card {{
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
            border-top: 4px solid #667eea;
        }}
        .stat-number {{
            font-size: 2.5em;
            font-weight: bold;
            color: #667eea;
        }}
        .stat-label {{
            font-size: 0.9em;
            color: #666;
            margin-top: 5px;
        }}
        .protocol-list {{
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            margin-top: 15px;
        }}
        .protocol-tag {{
            background: #e3f2fd;
            padding: 5px 15px;
            border-radius: 20px;
            font-size: 0.9em;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }}
        th, td {{
            padding: 12px 15px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background-color: #f8f9fa;
            font-weight: 600;
        }}
        tr:hover {{ background-color: #f5f5f5; }}
        .risk-badge {{
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: bold;
            margin: 5px;
        }}
        .risk-critical {{ background-color: #f44336; color: white; }}
        .risk-high {{ background-color: #ff9800; color: white; }}
        .risk-medium {{ background-color: #ffeb3b; color: #333; }}
        .risk-low {{ background-color: #4caf50; color: white; }}
        .recommendation {{
            padding: 15px;
            margin: 10px 0;
            background: #e8f5e9;
            border-left: 5px solid #4caf50;
            border-radius: 5px;
        }}
        .timestamp {{
            color: #777;
            font-size: 0.9em;
            margin-top: 30px;
            text-align: center;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔍 Reporte de Análisis de Seguridad</h1>
        <p>Análisis de tráfico de red utilizando IA - {datetime.now().strftime('%d/%m/%Y %H:%M')}</p>
    </div>
    
    {self._generate_html_summary()}
    
    {self._generate_html_statistics()}
    
    {self._generate_html_alerts()}
    
    {self._generate_html_gemini_analysis()}
    
    {self._generate_html_recommendations()}
    
    <div class="section">
        <h2>📋 Información Técnica Detallada</h2>
        {self._generate_html_technical_details()}
    </div>
    
    <div class="timestamp">
        Reporte generado el {datetime.now().strftime('%d/%m/%Y a las %H:%M:%S')} |
        Herramienta: PCAP Analyzer v1.0 con Gemini AI
    </div>
</body>
</html>
        '''
        
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        print(f"🌐 Reporte HTML generado: {filename}")
        return str(filename)
    
    def _generate_basic_info(self) -> List[str]:
        """Genera la sección de información básica"""
        exec_summary = self.pcap_data.get('summary', {}).get('executive_summary', {})
        
        return [
            "1. INFORMACIÓN BÁSICA",
            "-" * 40,
            f"Archivo analizado: {exec_summary.get('filename', 'Desconocido')}",
            f"Fecha de análisis: {exec_summary.get('analysis_date', datetime.now().isoformat())}",
            f"Total de paquetes procesados: {exec_summary.get('total_packets_processed', 0)}",
            f"Alertas detectadas: {exec_summary.get('total_alerts', 0)}",
            f"Alertas críticas: {exec_summary.get('critical_alerts', 0)}",
            ""
        ]
    
    def _generate_statistics(self) -> List[str]:
        """Genera la sección de estadísticas"""
        stats = self.pcap_data.get('statistics', {}).get('general', {})
        proto_dist = self.pcap_data.get('summary', {}).get('protocol_distribution', {})
        
        lines = [
            "2. ESTADÍSTICAS DEL TRÁFICO",
            "-" * 40,
            f"Paquetes totales: {stats.get('total_packets', 0)}",
            f"IPs origen únicas: {stats.get('unique_src_ips', 0)}",
            f"IPs destino únicas: {stats.get('unique_dst_ips', 0)}",
            f"Puertos únicos: {stats.get('unique_ports', 0)}",
            "",
            "Distribución de protocolos:"
        ]
        
        for protocol, count in sorted(proto_dist.items(), key=lambda x: x[1], reverse=True)[:10]:
            lines.append(f"  • {protocol}: {count} paquetes ({count/stats.get('total_packets', 1)*100:.1f}%)")
        
        lines.append("")
        return lines
    
    def _generate_security_alerts(self) -> List[str]:
        """Genera la sección de alertas de seguridad"""
        alerts = self.pcap_data.get('alerts', [])
        
        if not alerts:
            return [
                "3. ALERTAS DE SEGURIDAD",
                "-" * 40,
                "✅ No se detectaron alertas de seguridad.",
                ""
            ]
        
        lines = [
            "3. ALERTAS DE SEGURIDAD",
            "-" * 40,
            f"Total de alertas: {len(alerts)}",
            ""
        ]
        
        # Agrupar por severidad
        severity_groups = {'CRITICAL': [], 'HIGH': [], 'MEDIUM': [], 'LOW': []}
        
        for alert in alerts:
            severity = alert.get('severity', 'MEDIUM')
            if severity in severity_groups:
                severity_groups[severity].append(alert)
        
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            group_alerts = severity_groups[severity]
            if group_alerts:
                lines.append(f"\n{severity} ({len(group_alerts)} alertas):")
                lines.append("-" * 30)
                for alert in group_alerts[:5]:  # Mostrar máximo 5 por grupo
                    lines.append(f"• {alert.get('message', 'Sin descripción')}")
                    if 'src' in alert and 'dst' in alert:
                        lines.append(f"  Origen: {alert['src']} → Destino: {alert['dst']}")
        
        lines.append("")
        return lines
    
    def _generate_gemini_analysis(self) -> List[str]:
        """Genera la sección del análisis de Gemini"""
        if not self.gemini_analysis.get('success'):
            return [
                "4. ANÁLISIS CON IA",
                "-" * 40,
                "⚠️ No se pudo obtener análisis de Gemini.",
                f"Error: {self.gemini_analysis.get('error', 'Desconocido')}",
                ""
            ]
        
        analysis = self.gemini_analysis.get('analysis', {})
        sections = analysis.get('sections', {})
        
        lines = [
            "4. ANÁLISIS CON IA (Gemini)",
            "-" * 40,
            f"Nivel de riesgo: {analysis.get('risk_level', 'NO DETERMINADO')}",
            ""
        ]
        
        if 'resumen_ejecutivo' in sections:
            lines.append("Resumen Ejecutivo:")
            lines.append("-" * 30)
            lines.append(sections['resumen_ejecutivo'].strip())
            lines.append("")
        
        if 'analisis_tecnico' in sections:
            lines.append("Análisis Técnico:")
            lines.append("-" * 30)
            lines.append(sections['analisis_tecnico'].strip())
            lines.append("")
        
        return lines
    
    def _generate_recommendations(self) -> List[str]:
        """Genera la sección de recomendaciones"""
        exec_summary = self.pcap_data.get('summary', {}).get('executive_summary', {})
        recommendations = exec_summary.get('recommended_actions', [])
        
        lines = [
            "5. RECOMENDACIONES",
            "-" * 40,
            "Basado en el análisis realizado, se recomienda:",
            ""
        ]
        
        for i, rec in enumerate(recommendations, 1):
            lines.append(f"{i}. {rec}")
        
        # Agregar recomendaciones de Gemini si están disponibles
        if self.gemini_analysis.get('success'):
            gemini_sections = self.gemini_analysis.get('analysis', {}).get('sections', {})
            if 'recomendaciones' in gemini_sections:
                lines.append("\nRecomendaciones adicionales de Gemini:")
                lines.append("-" * 30)
                lines.append(gemini_sections['recomendaciones'].strip())
        
        lines.append("")
        return lines
    
    def _generate_technical_appendix(self) -> List[str]:
        """Genera el apéndice técnico"""
        lines = [
            "APÉNDICE TÉCNICO",
            "=" * 40,
            "",
            "Conversaciones de red más activas:"
        ]
        
        top_conv = self.pcap_data.get('summary', {}).get('top_conversations', {})
        for conv, count in list(top_conv.items())[:10]:
            lines.append(f"  • {conv}: {count} paquetes")
        
        lines.append("\nLínea de tiempo de eventos importantes:")
        timeline = self.pcap_data.get('timeline', [])
        for event in timeline[:10]:
            lines.append(f"  • [{event.get('time', 'N/A')}] {event.get('event')}: {event.get('description')}")
        
        lines.append("\n" + "=" * 80)
        lines.append("FIN DEL REPORTE")
        
        return lines
    
    def _generate_html_summary(self) -> str:
        """Genera el resumen HTML"""
        exec_summary = self.pcap_data.get('summary', {}).get('executive_summary', {})
        risk_level = self.gemini_analysis.get('analysis', {}).get('risk_level', 'NO DETERMINADO')
        
        risk_class = {
            'CRÍTICO': 'risk-critical',
            'ALTO': 'risk-high',
            'MEDIO': 'risk-medium',
            'BAJO': 'risk-low'
        }.get(risk_level, 'risk-medium')
        
        return f'''
        <div class="section">
            <h2>📈 Resumen Ejecutivo</h2>
            <div class="stat-grid">
                <div class="stat-card">
                    <div class="stat-number">{exec_summary.get('total_packets_processed', 0)}</div>
                    <div class="stat-label">Paquetes Analizados</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">{exec_summary.get('total_alerts', 0)}</div>
                    <div class="stat-label">Alertas Totales</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">{exec_summary.get('critical_alerts', 0)}</div>
                    <div class="stat-label">Alertas Críticas</div>
                </div>
                <div class="stat-card">
                    <div class="stat-number">{len(self.pcap_data.get('statistics', {}).get('general', {{}}).get('unique_src_ips', 0))}</div>
                    <div class="stat-label">IPs Únicas</div>
                </div>
            </div>
            
            <p><strong>Archivo:</strong> {html.escape(exec_summary.get('filename', 'Desconocido'))}</p>
            <p><strong>Nivel de Riesgo:</strong> <span class="risk-badge {risk_class}">{risk_level}</span></p>
            <p><strong>Hallazgos Principales:</strong></p>
            <ul>
                {''.join(f'<li>{html.escape(finding)}</li>' for finding in exec_summary.get('main_findings', []))}
            </ul>
        </div>
        '''
    
    def _generate_html_statistics(self) -> str:
        """Genera las estadísticas en HTML"""
        stats = self.pcap_data.get('statistics', {}).get('general', {})
        proto_dist = self.pcap_data.get('summary', {}).get('protocol_distribution', {})
        
        protocol_html = ""
        for protocol, count in sorted(proto_dist.items(), key=lambda x: x[1], reverse=True)[:15]:
            percentage = (count / stats.get('total_packets', 1)) * 100
            protocol_html += f'<span class="protocol-tag">{protocol}: {count} ({percentage:.1f}%)</span>'
        
        return f'''
        <div class="section">
            <h2>📊 Estadísticas Detalladas</h2>
            <table>
                <tr>
                    <th>Métrica</th>
                    <th>Valor</th>
                    <th>Descripción</th>
                </tr>
                <tr>
                    <td><strong>Paquetes Totales</strong></td>
                    <td>{stats.get('total_packets', 0)}</td>
                    <td>Total de paquetes en la captura</td>
                </tr>
                <tr>
                    <td><strong>IPs Origen Únicas</strong></td>
                    <td>{stats.get('unique_src_ips', 0)}</td>
                    <td>Direcciones IP origen diferentes</td>
                </tr>
                <tr>
                    <td><strong>IPs Destino Únicas</strong></td>
                    <td>{stats.get('unique_dst_ips', 0)}</td>
                    <td>Direcciones IP destino diferentes</td>
                </tr>
                <tr>
                    <td><strong>Puertos Únicos</strong></td>
                    <td>{stats.get('unique_ports', 0)}</td>
                    <td>Puertos destino diferentes</td>
                </tr>
            </table>
            
            <h3>Protocolos Detectados</h3>
            <div class="protocol-list">
                {protocol_html}
            </div>
        </div>
        '''
    
    def _generate_html_alerts(self) -> str:
        """Genera las alertas en HTML"""
        alerts = self.pcap_data.get('alerts', [])
        
        if not alerts:
            return '''
            <div class="section">
                <h2>✅ Estado de Seguridad</h2>
                <p style="color: green; font-weight: bold;">No se detectaron alertas de seguridad en esta captura.</p>
                <p>El tráfico analizado parece normal según los patrones establecidos.</p>
            </div>
            '''
        
        alert_html = ""
        for alert in alerts[:20]:  # Mostrar máximo 20 alertas
            severity = alert.get('severity', 'MEDIUM').lower()
            alert_html += f'''
            <div class="alert-{severity}">
                <p><strong>{alert.get('type', 'ALERTA')}</strong> - Severidad: {alert.get('severity', 'MEDIUM')}</p>
                <p>{html.escape(alert.get('message', 'Sin descripción'))}</p>
                <small>Paquete: {alert.get('packet', 'N/A')} | Origen: {alert.get('src', 'N/A')} | Destino: {alert.get('dst', 'N/A')}</small>
            </div>
            '''
        
        return f'''
        <div class="section">
            <h2>🚨 Alertas de Seguridad ({len(alerts)})</h2>
            <p>Se detectaron {len(alerts)} eventos de seguridad que requieren atención:</p>
            {alert_html}
        </div>
        '''
    
    def _generate_html_gemini_analysis(self) -> str:
        """Genera el análisis de Gemini en HTML"""
        if not self.gemini_analysis.get('success'):
            return f'''
            <div class="section">
                <h2>🤖 Análisis con IA</h2>
                <p style="color: orange;">⚠️ No se pudo obtener análisis de Gemini</p>
                <p>Error: {html.escape(str(self.gemini_analysis.get('error', 'Desconocido')))}</p>
            </div>
            '''
        
        analysis = self.gemini_analysis.get('analysis', {})
        sections = analysis.get('sections', {})
        
        gemini_html = ""
        for section_name, section_content in sections.items():
            if section_content.strip():
                gemini_html += f'''
                <h3>{section_name.replace('_', ' ').title()}</h3>
                <div style="background: #f8f9fa; padding: 15px; border-radius: 5px; margin: 10px 0;">
                    {section_content.replace('\n', '<br>')}
                </div>
                '''
        
        return f'''
        <div class="section">
            <h2>🤖 Análisis Inteligente con Gemini AI</h2>
            <p>Análisis contextual realizado por el modelo {self.gemini_analysis.get('model_used', 'Gemini')}:</p>
            {gemini_html}
        </div>
        '''
    
    def _generate_html_recommendations(self) -> str:
        """Genera las recomendaciones en HTML"""
        exec_summary = self.pcap_data.get('summary', {}).get('executive_summary', {})
        recommendations = exec_summary.get('recommended_actions', [])
        
        rec_html = ""
        for i, rec in enumerate(recommendations, 1):
            rec_html += f'''
            <div class="recommendation">
                <strong>Recomendación #{i}:</strong> {html.escape(rec)}
            </div>
            '''
        
        return f'''
        <div class="section">
            <h2>🛡️ Recomendaciones de Mitigación</h2>
            <p>Basado en el análisis, se recomiendan las siguientes acciones:</p>
            {rec_html}
            
            <h3>Plan de Acción Sugerido</h3>
            <ol>
                <li><strong>Inmediato (24-48 horas):</strong> Revisar y aplicar las recomendaciones críticas</li>
                <li><strong>Corto Plazo (1-2 semanas):</strong> Implementar medidas preventivas</li>
                <li><strong>Mediano Plazo (1 mes):</strong> Revisar políticas de seguridad</li>
                <li><strong>Largo Plazo (3 meses):</strong> Establecer monitoreo continuo</li>
            </ol>
        </div>
        '''
    
    def _generate_html_technical_details(self) -> str:
        """Genera detalles técnicos en HTML"""
        top_conv = self.pcap_data.get('summary', {}).get('top_conversations', {})
        
        conv_html = ""
        for conv, count in list(top_conv.items())[:15]:
            conv_html += f"<li><code>{conv}</code>: {count} paquetes</li>"
        
        return f'''
        <h3>Conversaciones de Red</h3>
        <p>Top 15 conexiones más activas:</p>
        <ul>
            {conv_html}
        </ul>
        
        <h3>Metadatos del Análisis</h3>
        <table>
            <tr>
                <td>Fecha del análisis</td>
                <td>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</td>
            </tr>
            <tr>
                <td>Modelo de IA utilizado</td>
                <td>{self.gemini_analysis.get('model_used', 'N/A')}</td>
            </tr>
            <tr>
                <td>Total de palabras analizadas</td>
                <td>{self.gemini_analysis.get('analysis', {{}}).get('word_count', 0)}</td>
            </tr>
        </table>
        '''
    
    def _extract_network_insights(self) -> Dict:
        """Extrae insights de la red"""
        return {
            "top_talkers": self._get_top_talkers(),
            "protocol_anomalies": self._detect_protocol_anomalies(),
            "port_activity": self._analyze_port_activity()
        }
    
    def _extract_iocs(self) -> List[Dict]:
        """Extrae Indicadores de Compromiso (IOCs)"""
        iocs = []
        
        for alert in self.pcap_data.get('alerts', []):
            if alert.get('severity') in ['HIGH', 'CRITICAL']:
                ioc = {
                    "type": alert.get('type'),
                    "description": alert.get('message'),
                    "severity": alert.get('severity'),
                    "timestamp": alert.get('timestamp', self.timestamp),
                    "source_ip": alert.get('src'),
                    "destination_ip": alert.get('dst')
                }
                iocs.append(ioc)
        
        return iocs
    
    def _get_top_talkers(self) -> List[Dict]:
        """Identifica los hosts más activos"""
        from collections import Counter
        
        src_counter = Counter()
        dst_counter = Counter()
        
        for packet in self.pcap_data.get('detailed_data', []):
            if 'src_ip' in packet:
                src_counter[packet['src_ip']] += 1
            if 'dst_ip' in packet:
                dst_counter[packet['dst_ip']] += 1
        
        return {
            "top_sources": [{"ip": ip, "count": count} for ip, count in src_counter.most_common(10)],
            "top_destinations": [{"ip": ip, "count": count} for ip, count in dst_counter.most_common(10)]
        }
    
    def _detect_protocol_anomalies(self) -> List[Dict]:
        """Detecta anomalías en protocolos"""
        anomalies = []
        proto_dist = self.pcap_data.get('summary', {}).get('protocol_distribution', {})
        total_packets = sum(proto_dist.values())
        
        # Protocolos poco comunes en redes empresariales
        unusual_protocols = ['ICMP', 'ARP', 'IGMP', 'SSDP', 'NetBIOS']
        
        for protocol in unusual_protocols:
            if protocol in proto_dist:
                percentage = (proto_dist[protocol] / total_packets) * 100
                if percentage > 10:  # Más del 10% es sospechoso
                    anomalies.append({
                        "protocol": protocol,
                        "percentage": percentage,
                        "concern": "Alto volumen de protocolo de control/descubrimiento"
                    })
        
        return anomalies
    
    def _analyze_port_activity(self) -> Dict:
        """Analiza actividad en puertos"""
        port_counter = Counter()
        
        for packet in self.pcap_data.get('detailed_data', []):
            if 'dst_port' in packet:
                port_counter[packet['dst_port']] += 1
        
        # Clasificar puertos
        common_ports = [80, 443, 53, 22, 25]  # HTTP, HTTPS, DNS, SSH, SMTP
        suspicious = []
        unusual = []
        
        for port, count in port_counter.most_common(20):
            if port in Config.SUSPICIOUS_PORTS:
                suspicious.append({"port": port, "count": count})
            elif port not in common_ports and port < 1024:  # Puertos bien conocidos
                unusual.append({"port": port, "count": count})
        
        return {
            "most_active_ports": [{"port": port, "count": count} for port, count in port_counter.most_common(10)],
            "suspicious_ports": suspicious,
            "unusual_ports": unusual
        }