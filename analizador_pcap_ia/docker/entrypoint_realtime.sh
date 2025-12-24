#!/bin/bash
# Script de inicio para captura en tiempo real

set -e

echo "🚀 Iniciando Sistema de Captura en Tiempo Real..."

# Verificar API Key
if [ -z "$GEMINI_API_KEY" ]; then
    if [ -f "/home/analyzer/app/.env" ]; then
        echo "📄 Usando API Key desde archivo .env"
        export $(grep -v '^#' /home/analyzer/app/.env | xargs)
    else
        echo "❌ ERROR: GEMINI_API_KEY no definida"
        echo "   Usa: docker run -e GEMINI_API_KEY=tu_clave"
        exit 1
    fi
fi

# Configurar interfaz de red
if [ -z "$NETWORK_INTERFACE" ]; then
    # Detectar interfaz automáticamente
    export NETWORK_INTERFACE=$(ip route | grep default | awk '{print $5}' | head -1)
    echo "🔍 Interfaz detectada: $NETWORK_INTERFACE"
fi

# Configurar captura
if [ -z "$CAPTURE_DURATION" ]; then
    export CAPTURE_DURATION=60  # 60 segundos por defecto
fi

if [ -z "$CAPTURE_FILTER" ]; then
    export CAPTURE_FILTER=""
fi

echo "🎯 Configuración:"
echo "   • Interfaz: $NETWORK_INTERFACE"
echo "   • Duración: $CAPTURE_DURATION segundos"
echo "   • Filtro: ${CAPTURE_FILTER:-Ninguno}"
echo "   • Formato: ${REPORT_FORMAT:-html}"

# Verificar que la interfaz existe
if ! ip link show "$NETWORK_INTERFACE" > /dev/null 2>&1; then
    echo "⚠️  Advertencia: Interfaz $NETWORK_INTERFACE no encontrada"
    echo "   Interfaces disponibles:"
    ip link show | grep '^[0-9]' | awk -F: '{print "   • " $2}'
    echo "   Usando eth0 como respaldo..."
    export NETWORK_INTERFACE="eth0"
fi

# Modo de operación
if [ "$1" = "schedule" ]; then
    echo "⏰ Iniciando en modo programado..."
    exec python main_realtime.py --schedule ${SCHEDULE_INTERVAL:-30} ${CAPTURE_DURATION} \
        --interface "$NETWORK_INTERFACE" --filter "$CAPTURE_FILTER" --format "${REPORT_FORMAT:-html}"
    
elif [ "$1" = "monitor" ]; then
    echo "👁️  Iniciando en modo monitoreo continuo..."
    exec python main_realtime.py --monitor \
        --interface "$NETWORK_INTERFACE" --filter "$CAPTURE_FILTER" --format "${REPORT_FORMAT:-html}"
    
else
    # Modo captura única o mostrar ayuda
    exec python main_realtime.py "$@"
fi