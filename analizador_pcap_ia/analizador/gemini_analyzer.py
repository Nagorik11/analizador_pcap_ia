#!/usr/bin/env python3
"""
Integración con Google Gemini para análisis inteligente de PCAPs
"""

import google.generativeai as genai
import json
import subprocess
from pathlib import Path
from datetime import datetime
import os
from config.settings import Config

class GeminiPCAPAnalyzer:
    """Analiza PCAPs usando Gemini AI"""
    
    def __init__(self, api_key=None):
        self.api_key = api_key or Config.GEMINI_API_KEY
        
        if not self.api_key or self.api_key == "TU_API_KEY_AQUI":
            print("⚠️  API Key de Gemini no configurada")
            print("💡 Obtén una en: https://makersuite.google.com/app/apikey")
            print("💡 Luego edita el archivo .env")
            self.available = False
            return
        
        try:
            genai.configure(api_key=self.api_key)
            self.model = genai.GenerativeModel('gemini-2.5-flash')  
            self.available = True
            print("✅ Gemini AI configurado correctamente")
        except Exception as e:
            print(f"❌ Error configurando Gemini: {e}")
            self.available = False
    
    def extract_pcap_summary(self, pcap_file: Path) -> dict:
        """Extrae un resumen detallado del PCAP usando tshark"""
        
        if not pcap_file.exists():
            return {"error": "Archivo no encontrado"}
        
        print(f"📋 Extrayendo información de {pcap_file.name}...")
        
        summary = {
            "filename": pcap_file.name,
            "filepath": str(pcap_file),
            "size_bytes": pcap_file.stat().st_size,
            "capture_time": datetime.fromtimestamp(pcap_file.stat().st_mtime).isoformat(),
            "analysis_time": datetime.now().isoformat()
        }
        
        # 1. Estadísticas generales
        try:
            cmd = ['tshark', '-r', str(pcap_file), '-z', 'io,stat,0', '-q']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                for line in lines:
                    if 'frames' in line.lower() and 'bytes' in line.lower():
                        parts = line.split('|')
                        if len(parts) > 3:
                            summary["total_frames"] = parts[1].strip()
                            summary["total_bytes"] = parts[2].strip()
                            break
        except:
            pass
        
        # 2. Protocolos detectados
        try:
            cmd = ['tshark', '-r', str(pcap_file), '-z', 'io,phs', '-q']
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                protocols = []
                lines = result.stdout.split('\n')
                
                for line in lines:
                    if 'Protocol' in line or 'protocol' in line.lower():
                        if 'Hierarchy' not in line:
                            protocols.append(line.strip())
                
                summary["protocols"] = protocols[:10]  # Primeros 10 protocolos
        except:
            pass
        
        # 3. Conversaciones principales
        try:
            cmd = [
                'tshark', '-r', str(pcap_file),
                '-z', 'conv,ip',
                '-q'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0:
                conversations = []
                lines = result.stdout.split('\n')
                
                for line in lines:
                    if '<->' in line and 'Address' not in line:
                        conversations.append(line.strip())
                
                summary["conversations"] = conversations[:5]  # Primeras 5 conversaciones
        except:
            pass
        
        # 4. Alertas básicas
        summary["alerts"] = self._check_basic_alerts(pcap_file)
        
        return summary
    
    def _check_basic_alerts(self, pcap_file: Path) -> list:
        """Comprueba alertas básicas de seguridad"""
        
        alerts = []
        
        # Puertos sospechosos
        suspicious_ports = [4444, 31337, 6667, 23, 21, 22]
        
        for port in suspicious_ports:
            try:
                cmd = [
                    'tshark', '-r', str(pcap_file),
                    '-Y', f'tcp.port == {port} or udp.port == {port}',
                    '-q', '-z', 'io,stat,0'
                ]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                
                if result.returncode == 0 and 'frames' in result.stdout:
                    for line in result.stdout.split('\n'):
                        if 'frames' in line and '|' in line:
                            parts = line.split('|')
                            frames = parts[1].strip()
                            if frames.isdigit() and int(frames) > 0:
                                alerts.append({
                                    "type": "SUSPICIOUS_PORT",
                                    "severity": "MEDIUM",
                                    "message": f"Tráfico detectado en puerto sospechoso {port}",
                                    "port": port,
                                    "frames": frames
                                })
                                break
            except:
                pass
        
        # DNS queries a dominios sospechosos
        try:
            cmd = [
                'tshark', '-r', str(pcap_file),
                '-Y', 'dns',
                '-T', 'fields', '-e', 'dns.qry.name',
                '-q'
            ]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            
            if result.returncode == 0:
                suspicious_domains = ['.tk', '.xyz', '.top', '.gq', '.ml']
                domains = result.stdout.split('\n')
                
                for domain in domains:
                    domain = domain.strip().lower()
                    if domain:
                        for suspicious in suspicious_domains:
                            if suspicious in domain:
                                alerts.append({
                                    "type": "SUSPICIOUS_DNS",
                                    "severity": "LOW",
                                    "message": f"Consulta DNS a dominio sospechoso: {domain}",
                                    "domain": domain
                                })
                                break
        except:
            pass
        
        return alerts
    
    def analyze_with_gemini(self, pcap_summary: dict) -> dict:
        """Analiza el resumen del PCAP con Gemini"""
        
        if not self.available:
            return {"error": "Gemini no disponible", "summary": pcap_summary}
        
        print("🤖 Consultando a Gemini para análisis avanzado...")
        
        try:
            # Preparar prompt
            prompt = self._create_analysis_prompt(pcap_summary)
            
            # Llamar a Gemini
            response = self.model.generate_content(
                prompt,
                generation_config={
                    "temperature": 1.0,
                    "top_p": 0.8,
                    "top_k": 40,
                    "max_output_tokens": 10500,
                }
            )
            
            # Parsear respuesta
            analysis = self._parse_gemini_response(response.text)
            
            return {
                "success": True,
                "gemini_analysis": analysis,
                "pcap_summary": pcap_summary,
                "timestamp": datetime.now().isoformat()
            }
            
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "pcap_summary": pcap_summary
            }
    
    def _create_analysis_prompt(self, pcap_summary: dict) -> str:
        """Crea el prompt para Gemini"""
        
        prompt = f"""
        Eres un experto en ciberseguridad y análisis forense de redes.
        Analiza estos datos de una captura de red (PCAP) y proporciona un informe.
        
        INFORMACIÓN DE LA CAPTURA:
        --------------------------
        Archivo: {pcap_summary.get('filename', 'Desconocido')}
        Tamaño: {pcap_summary.get('size_bytes', 0) / 1024:.2f} KB
        Paquetes totales: {pcap_summary.get('total_frames', 'Desconocido')}
        
        PROTOCOLOS DETECTADOS:
        {chr(10).join(pcap_summary.get('protocols', ['Ninguno']))}
        
        CONVERSACIONES PRINCIPALES:
        {chr(10).join(pcap_summary.get('conversations', ['Ninguna']))}
        
        ALERTAS BÁSICAS:
        {chr(10).join([f"- {alert['message']}" for alert in pcap_summary.get('alerts', [])]) or "Ninguna"}
        
        INSTRUCCIONES:
        -------------
        Proporciona un análisis en ESPAÑOL con:
        1. RESUMEN EJECUTIVO (para no técnicos)
        2. HALLAZGOS TÉCNICOS (para equipo de seguridad)
        3. RECOMENDACIONES (acciones a tomar)
        4. NIVEL DE RIESGO (Bajo/Medio/Alto/Crítico)
        
        Sé conciso pero completo. Usa emojis para hacerlo más legible.
        
        ANÁLISIS:
        """
        
        return prompt
    
    def _parse_gemini_response(self, response_text: str) -> dict:
        """Parsea la respuesta de Gemini"""
        
        # Determinar nivel de riesgo
        risk_level = "BAJO"
        if "crítico" in response_text.lower() or "critico" in response_text.lower():
            risk_level = "CRÍTICO"
        elif "alto" in response_text.lower():
            risk_level = "ALTO"
        elif "medio" in response_text.lower():
            risk_level = "MEDIO"
        
        return {
            "text": response_text,
            "risk_level": risk_level,
            "word_count": len(response_text.split())
        }
    
    def generate_report(self, analysis_result: dict, output_format: str = "txt") -> Path:
        """Genera un reporte del análisis"""
        
        if not analysis_result.get("success"):
            print("❌ No se puede generar reporte: análisis falló")
            return None
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"report_gemini_{timestamp}.{output_format}"
        report_file = Config.REPORTS_DIR / filename
        
        try:
            with open(report_file, 'w', encoding='utf-8') as f:
                if output_format == "json":
                    json.dump(analysis_result, f, indent=2, ensure_ascii=False)
                else:
                    # Formato texto legible
                    f.write("="*60 + "\n")
                    f.write("📊 REPORTE DE ANÁLISIS PCAP CON IA\n")
                    f.write("="*60 + "\n\n")
                    
                    f.write("📋 INFORMACIÓN DE LA CAPTURA:\n")
                    f.write("-"*40 + "\n")
                    summary = analysis_result.get("pcap_summary", {})
                    f.write(f"Archivo: {summary.get('filename', 'N/A')}\n")
                    f.write(f"Tamaño: {summary.get('size_bytes', 0) / 1024:.2f} KB\n")
                    f.write(f"Paquetes: {summary.get('total_frames', 'N/A')}\n")
                    f.write(f"Hora análisis: {analysis_result.get('timestamp', 'N/A')}\n\n")
                    
                    f.write("🚨 NIVEL DE RIESGO: ")
                    risk = analysis_result.get('gemini_analysis', {}).get('risk_level', 'N/A')
                    if risk == "CRÍTICO":
                        f.write("🔴 CRÍTICO\n")
                    elif risk == "ALTO":
                        f.write("🟠 ALTO\n")
                    elif risk == "MEDIO":
                        f.write("🟡 MEDIO\n")
                    else:
                        f.write("🟢 BAJO\n")
                    
                    f.write("\n" + "="*60 + "\n")
                    f.write("🤖 ANÁLISIS DE GEMINI AI:\n")
                    f.write("="*60 + "\n\n")
                    
                    gemini_text = analysis_result.get('gemini_analysis', {}).get('text', '')
                    f.write(gemini_text)
                    
                    f.write("\n" + "="*60 + "\n")
                    f.write("📁 METADATOS DEL ANÁLISIS:\n")
                    f.write("="*60 + "\n")
                    f.write(f"Generado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"Modelo: Gemini 3.0 Flash\n")
                    f.write(f"Palabras: {analysis_result.get('gemini_analysis', {}).get('word_count', 0)}\n")
            
            print(f"📄 Reporte generado: {report_file}")
            return report_file
            
        except Exception as e:
            print(f"❌ Error generando reporte: {e}")
            return None

# Función de conveniencia
def analyze_pcap_with_ai(pcap_file: Path, api_key: str = None):
    """Función de alto nivel para análisis con IA"""
    
    print(f"\n{'='*60}")
    print("🤖 ANÁLISIS PCAP CON INTELIGENCIA ARTIFICIAL")
    print("="*60)
    
    analyzer = GeminiPCAPAnalyzer(api_key)
    
    if not analyzer.available:
        print("ℹ️  Continuando con análisis básico (sin IA)")
        return None
    
    # Extraer resumen
    pcap_summary = analyzer.extract_pcap_summary(pcap_file)
    
    # Analizar con Gemini
    result = analyzer.analyze_with_gemini(pcap_summary)
    
    # Generar reporte
    if result.get("success"):
        report_file = analyzer.generate_report(result, "txt")
        
        # Mostrar resumen en consola
        print("\n📋 RESUMEN DEL ANÁLISIS:")
        print("-"*40)
        
        risk = result.get('gemini_analysis', {}).get('risk_level', 'BAJO')
        if risk == "CRÍTICO":
            print(f"🚨 NIVEL DE RIESGO: 🔴 {risk}")
        elif risk == "ALTO":
            print(f"⚠️  NIVEL DE RIESGO: 🟠 {risk}")
        elif risk == "MEDIO":
            print(f"📊 NIVEL DE RIESGO: 🟡 {risk}")
        else:
            print(f"✅ NIVEL DE RIESGO: 🟢 {risk}")
        
        # Mostrar primeros 500 caracteres del análisis
        gemini_text = result.get('gemini_analysis', {}).get('text', '')
        preview = gemini_text[:500] + "..." if len(gemini_text) > 500 else gemini_text
        print(f"\n📝 VISTA PREVIA:\n{preview}")
        
        print(f"\n📄 Reporte completo en: {report_file}")
        
        return result
    else:
        print(f"❌ Error en análisis IA: {result.get('error')}")
        return None