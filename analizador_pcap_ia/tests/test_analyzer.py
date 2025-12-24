"""
Pruebas unitarias para el sistema de análisis
"""

import unittest
import tempfile
import json
from pathlib import Path
import sys
from unittest.mock import Mock, patch, MagicMock

# Agregar el directorio padre al path para importar los módulos
sys.path.insert(0, str(Path(__file__).parent.parent))

from analizador.pcap_processor import PCAPProcessor
from analizador.gemini_analyzer import GeminiAnalyzer
from utils.file_handler import FileHandler
from utils.logger import AnalysisLogger

class TestPCAPProcessor(unittest.TestCase):
    """Pruebas para el procesador de PCAP"""
    
    def setUp(self):
        """Configuración inicial para las pruebas"""
        self.test_data_dir = Path(__file__).parent / "test_data"
        self.test_data_dir.mkdir(exist_ok=True)
        
        # Crear un PCAP de prueba simulado
        self.sample_pcap = self.test_data_dir / "sample.pcap"
        
        # Para pruebas reales, necesitaríamos un PCAP real
        # Por ahora creamos un archivo dummy
        with open(self.sample_pcap, 'wb') as f:
            # Escribir un encabezado PCAP básico
            f.write(b'\xd4\xc3\xb2\xa1' + b'\x00' * 20)  # Magic number + header
        
        self.processor = PCAPProcessor(str(self.sample_pcap))
    
    def tearDown(self):
        """Limpieza después de las pruebas"""
        if self.sample_pcap.exists():
            self.sample_pcap.unlink()
        if self.test_data_dir.exists():
            # Eliminar todos los archivos en el directorio de prueba
            for file in self.test_data_dir.iterdir():
                file.unlink()
            self.test_data_dir.rmdir()
    
    def test_processor_initialization(self):
        """Prueba la inicialización del procesador"""
        self.assertEqual(self.processor.pcap_file, str(self.sample_pcap))
        self.assertIsNone(self.processor.capture)
        self.assertEqual(self.processor.summary, {})
        self.assertEqual(self.processor.detailed_data, [])
        self.assertEqual(self.processor.alerts, [])
    
    @patch('analizador.pcap_processor.pyshark.FileCapture')
    def test_process_with_pyshark(self, mock_file_capture):
        """Prueba el procesamiento con pyshark (mock)"""
        # Configurar mock
        mock_packet = Mock()
        mock_packet.highest_layer = 'TCP'
        mock_packet.length = '100'
        mock_packet.sniff_time = '2024-01-01 12:00:00'
        mock_packet.ip = Mock()
        mock_packet.ip.src = '192.168.1.1'
        mock_packet.ip.dst = '192.168.1.2'
        mock_packet.ip.ttl = '64'
        mock_packet.tcp = Mock()
        mock_packet.tcp.srcport = '12345'
        mock_packet.tcp.dstport = '80'
        mock_packet.tcp.flags = '0x18'
        
        mock_capture = Mock()
        mock_capture.__iter__.return_value = [mock_packet]
        mock_file_capture.return_value = mock_capture
        
        # Ejecutar procesamiento
        result = self.processor.process(max_packets=1)
        
        # Verificar resultados
        self.assertIn('summary', result)
        self.assertIn('detailed_data', result)
        self.assertIn('alerts', result)
        
        summary = result['summary']
        self.assertIn('protocol_distribution', summary)
        self.assertIn('total_packets_processed', summary)
        
        # Verificar que se extrajo información del paquete
        detailed_data = result['detailed_data']
        self.assertTrue(len(detailed_data) > 0)
        
        packet_info = detailed_data[0]
        self.assertEqual(packet_info['src_ip'], '192.168.1.1')
        self.assertEqual(packet_info['dst_ip'], '192.168.1.2')
        self.assertEqual(packet_info['protocol'], 'TCP')
    
    def test_extract_packet_info(self):
        """Prueba la extracción de información de paquetes"""
        mock_packet = Mock()
        mock_packet.highest_layer = 'HTTP'
        mock_packet.length = '150'
        mock_packet.sniff_time = '2024-01-01 12:00:00'
        
        # Configurar atributos de red
        mock_packet.ip = Mock()
        mock_packet.ip.src = '10.0.0.1'
        mock_packet.ip.dst = '10.0.0.2'
        mock_packet.ip.ttl = '128'
        
        # Configurar atributos HTTP
        mock_packet.http = Mock()
        mock_packet.http.request_method = 'GET'
        mock_packet.http.host = 'example.com'
        mock_packet.http.request_uri = '/index.html'
        
        # Extraer información
        packet_info = self.processor._extract_packet_info(mock_packet, 0)
        
        # Verificar
        self.assertEqual(packet_info['index'], 0)
        self.assertEqual(packet_info['src_ip'], '10.0.0.1')
        self.assertEqual(packet_info['dst_ip'], '10.0.0.2')
        self.assertEqual(packet_info['protocol'], 'HTTP')
        self.assertIn('http_info', packet_info)
        self.assertEqual(packet_info['http_info']['method'], 'GET')
        self.assertEqual(packet_info['http_info']['host'], 'example.com')
    
    def test_check_for_anomalies_suspicious_port(self):
        """Prueba la detección de puertos sospechosos"""
        mock_packet = Mock()
        mock_packet.highest_layer = 'TCP'
        
        # Configurar puerto sospechoso (4444 - Metasploit)
        mock_packet.tcp = Mock()
        mock_packet.tcp.dstport = '4444'
        
        mock_packet.ip = Mock()
        mock_packet.ip.src = '192.168.1.100'
        mock_packet.ip.dst = '10.0.0.50'
        
        # Ejecutar detección
        self.processor._check_for_anomalies(mock_packet, 0)
        
        # Verificar que se generó una alerta
        self.assertTrue(len(self.processor.alerts) > 0)
        
        alert = self.processor.alerts[0]
        self.assertEqual(alert['type'], 'SUSPICIOUS_PORT')
        self.assertEqual(alert['severity'], 'HIGH')
        self.assertIn('4444', alert['message'])
    
    def test_generate_executive_summary(self):
        """Prueba la generación del resumen ejecutivo"""
        # Configurar datos de prueba
        self.processor.summary = {
            'protocol_distribution': {'TCP': 100, 'HTTP': 50, 'DNS': 30}
        }
        self.processor.alerts = [
            {'severity': 'HIGH', 'type': 'TEST', 'message': 'Test alert'},
            {'severity': 'CRITICAL', 'type': 'TEST', 'message': 'Critical alert'}
        ]
        
        # Generar resumen
        self.processor._generate_executive_summary()
        
        # Verificar
        exec_summary = self.processor.summary.get('executive_summary', {})
        self.assertIn('filename', exec_summary)
        self.assertIn('total_alerts', exec_summary)
        self.assertEqual(exec_summary['total_alerts'], 2)
        self.assertEqual(exec_summary['critical_alerts'], 1)
        self.assertIn('main_findings', exec_summary)
        self.assertIn('recommended_actions', exec_summary)

class TestGeminiAnalyzer(unittest.TestCase):
    """Pruebas para el analizador de Gemini"""
    
    def setUp(self):
        """Configuración inicial"""
        self.api_key = "test_api_key"
        self.analyzer = GeminiAnalyzer(self.api_key)
        
        # Datos de prueba
        self.sample_pcap_data = {
            'summary': {
                'executive_summary': {
                    'filename': 'test.pcap',
                    'total_packets_processed': 1000,
                    'total_alerts': 5,
                    'critical_alerts': 2
                },
                'protocol_distribution': {'TCP': 800, 'HTTP': 150, 'DNS': 50}
            },
            'alerts': [
                {'severity': 'HIGH', 'type': 'SUSPICIOUS_PORT', 'message': 'Test alert'}
            ],
            'statistics': {
                'general': {
                    'total_packets': 1000,
                    'unique_src_ips': 10,
                    'unique_dst_ips': 5
                }
            }
        }
    
    @patch('analizador.gemini_analyzer.genai.GenerativeModel')
    def test_analyze_pcap_data_success(self, mock_model):
        """Prueba el análisis exitoso con Gemini"""
        # Configurar mock
        mock_response = Mock()
        mock_response.text = """
        RESUMEN EJECUTIVO:
        Análisis completo.
        
        ANÁLISIS TÉCNICO:
        Detalles técnicos.
        
        RECOMENDACIONES:
        Recomendaciones aquí.
        """
        
        mock_generate = Mock()
        mock_generate.generate_content.return_value = mock_response
        
        mock_model_instance = Mock()
        mock_model_instance.generate_content = mock_generate
        mock_model.return_value = mock_model_instance
        
        # Ejecutar análisis
        result = self.analyzer.analyze_pcap_data(self.sample_pcap_data)
        
        # Verificar
        self.assertTrue(result['success'])
        self.assertIn('analysis', result)
        self.assertIn('raw_response', result)
        self.assertEqual(result['model_used'], 'gemini-1.5-flash')
    
    @patch('analizador.gemini_analyzer.genai.GenerativeModel')
    def test_analyze_pcap_data_failure(self, mock_model):
        """Prueba el análisis fallido con Gemini"""
        # Configurar mock para que falle
        mock_model.side_effect = Exception("API Error")
        
        # Ejecutar análisis
        result = self.analyzer.analyze_pcap_data(self.sample_pcap_data)
        
        # Verificar
        self.assertFalse(result['success'])
        self.assertIn('error', result)
        self.assertIn('API Error', result['error'])
    
    def test_extract_risk_level(self):
        """Prueba la extracción del nivel de riesgo"""
        # Test casos
        test_cases = [
            ("Riesgo CRÍTICO detectado", "CRÍTICO"),
            ("Alto riesgo identificado", "ALTO"),
            ("Riesgo medio presente", "MEDIO"),
            ("Bajo riesgo observado", "BAJO"),
            ("Sin información de riesgo", "NO DETERMINADO")
        ]
        
        for text, expected in test_cases:
            result = self.analyzer._extract_risk_level(text)
            self.assertEqual(result, expected)

class TestFileHandler(unittest.TestCase):
    """Pruebas para el manejador de archivos"""
    
    def setUp(self):
        """Configuración inicial"""
        self.temp_dir = tempfile.mkdtemp()
        self.test_file = Path(self.temp_dir) / "test.txt"
        
        with open(self.test_file, 'w') as f:
            f.write("Test content for hashing")
    
    def tearDown(self):
        """Limpieza"""
        import shutil
        shutil.rmtree(self.temp_dir)
    
    def test_find_pcap_files(self):
        """Prueba la búsqueda de archivos PCAP"""
        # Crear archivos de prueba
        test_files = [
            'capture1.pcap',
            'capture2.pcapng',
            'capture3.cap',
            'not_a_pcap.txt'
        ]
        
        for filename in test_files:
            filepath = Path(self.temp_dir) / filename
            filepath.touch()
        
        # Buscar archivos PCAP
        pcap_files = FileHandler.find_pcap_files(self.temp_dir, recursive=False)
        
        # Verificar
        self.assertEqual(len(pcap_files), 3)
        
        # Verificar extensiones
        extensions = {f.suffix.lower() for f in pcap_files}
        self.assertIn('.pcap', extensions)
        self.assertIn('.pcapng', extensions)
        self.assertIn('.cap', extensions)
    
    def test_validate_pcap_file(self):
        """Prueba la validación de archivos PCAP"""
        # Crear un archivo con magic number de PCAP
        pcap_file = Path(self.temp_dir) / "valid.pcap"
        
        with open(pcap_file, 'wb') as f:
            f.write(b'\xd4\xc3\xb2\xa1')  # Little-endian magic number
            f.write(b'\x00' * 100)  # Algún contenido
        
        # Validar
        is_valid, message = FileHandler.validate_pcap_file(str(pcap_file))
        
        self.assertTrue(is_valid)
        self.assertEqual(message, "Archivo PCAP válido")
    
    def test_calculate_file_hash(self):
        """Prueba el cálculo de hash de archivos"""
        hash_md5 = FileHandler.calculate_file_hash(str(self.test_file), 'md5')
        hash_sha256 = FileHandler.calculate_file_hash(str(self.test_file), 'sha256')
        
        # Verificar que se calculan hashes
        self.assertIsInstance(hash_md5, str)
        self.assertIsInstance(hash_sha256, str)
        
        # Verificar longitud (MD5: 32 chars, SHA256: 64 chars)
        self.assertEqual(len(hash_md5), 32)
        self.assertEqual(len(hash_sha256), 64)
    
    def test_get_file_info(self):
        """Prueba la obtención de información de archivos"""
        info = FileHandler.get_file_info(str(self.test_file))
        
        # Verificar campos
        self.assertEqual(info['filename'], 'test.txt')
        self.assertEqual(info['extension'], '.txt')
        self.assertTrue(info['size_bytes'] > 0)
        self.assertIn('size_human', info)
        self.assertIn('md5', info)
        self.assertIn('sha256', info)
        self.assertTrue(info['is_file'])
        self.assertFalse(info['is_dir'])

class TestLogger(unittest.TestCase):
    """Pruebas para el sistema de logging"""
    
    def setUp(self):
        """Configuración inicial"""
        self.logger = AnalysisLogger()
        self.logger.setup_logging(log_level="DEBUG", log_to_file=False)
    
    def test_logger_creation(self):
        """Prueba la creación del logger"""
        logger_instance = self.logger.get_logger()
        self.assertIsInstance(logger_instance, logging.Logger)
        self.assertEqual(logger_instance.name, 'pcap_analyzer')
    
    def test_log_analysis_start(self):
        """Prueba el registro de inicio de análisis"""
        # Capturar logs
        with self.assertLogs('pcap_analyzer.analysis', level='INFO') as log_context:
            self.logger.log_analysis_start('test.pcap', 'test123')
        
        # Verificar
        self.assertTrue(len(log_context.output) > 0)
        self.assertIn('Iniciando análisis', log_context.output[0])
        self.assertIn('test.pcap', log_context.output[0])
    
    def test_log_security_alert(self):
        """Prueba el registro de alertas de seguridad"""
        # Probamos con diferentes niveles de severidad
        test_cases = [
            ('CRITICAL', logging.CRITICAL),
            ('HIGH', logging.ERROR),
            ('MEDIUM', logging.WARNING),
            ('LOW', logging.INFO)
        ]
        
        for severity, expected_level in test_cases:
            with self.subTest(severity=severity):
                with self.assertLogs('pcap_analyzer.security', level=expected_level) as log_context:
                    self.logger.log_security_alert(
                        'TEST_ALERT', 
                        severity, 
                        'Test message'
                    )
                
                self.assertTrue(len(log_context.output) > 0)
                self.assertIn(severity, log_context.output[0])
                self.assertIn('TEST_ALERT', log_context.output[0])

if __name__ == '__main__':
    unittest.main(verbosity=2)