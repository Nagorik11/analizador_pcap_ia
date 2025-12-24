#!/bin/bash
# entrypoint.sh - Script de inicialización del contenedor

set -e

echo "🚀 Iniciando Analizador de PCAPs con IA..."

# Verificar variables de entorno requeridas
if [ -z "$GEMINI_API_KEY" ]; then
    echo "❌ ERROR: Variable GEMINI_API_KEY no está definida"
    echo "   Solución:"
    echo "   1. Pásala como variable de entorno: docker run -e GEMINI_API_KEY=tu_clave"
    echo "   2. O usa un archivo .env: docker run --env-file .env"
    exit 1
fi

# Verificar directorios de datos
if [ ! -d "/home/analyzer/data/input" ]; then
    echo "⚠️  Advertencia: Directorio /home/analyzer/data/input no existe"
    echo "   Creando directorio..."
    mkdir -p /home/analyzer/data/input
fi

if [ ! -d "/home/analyzer/data/output" ]; then
    echo "📁 Creando directorio de salida..."
    mkdir -p /home/analyzer/data/output
fi

# Verificar que haya archivos PCAP para analizar
PCAP_FILES=$(find /home/analyzer/data/input -name "*.pcap" -o -name "*.pcapng" | wc -l)

if [ "$PCAP_FILES" -eq "0" ]; then
    echo "ℹ️  No se encontraron archivos PCAP en /home/analyzer/data/input"
    echo "   Monta tus PCAPs: docker run -v ./tus_pcaps:/home/analyzer/data/input"
    echo "   Usando ejemplo de prueba..."
    # Descargar PCAP de ejemplo
    wget -q https://www.malware-traffic-analysis.net/2023/01/30/2023-01-30-traffic-analysis-exercise.pcap \
         -O /home/analyzer/data/input/ejemplo.pcap
fi

# Ejecutar el analizador
echo "🔍 Iniciando análisis..."
exec python main.py "$@"