#!/bin/bash
# Script de despliegue automatizado

set -e

echo "🚀 Desplegando Analizador de PCAPs..."

# Variables
PROJECT_NAME="pcap-analyzer"
DOCKER_DIR="docker"
DATA_DIR="data"

# Crear directorios necesarios
mkdir -p $DATA_DIR/input $DATA_DIR/output

# Construir imagen
echo "📦 Construyendo imagen Docker..."
docker build -f $DOCKER_DIR/Dockerfile -t $PROJECT_NAME:latest .

# Verificar archivo .env
if [ ! -f .env ]; then
    echo "⚠️  Archivo .env no encontrado. Creando ejemplo..."
    cp .env.example .env
    echo "✏️  Por favor edita .env con tu API key de Gemini"
    exit 1
fi

# Ejecutar contenedor
echo "🐳 Iniciando contenedor..."
docker-compose -f $DOCKER_DIR/docker-compose.yml up -d

echo "✅ Despliegue completado!"
echo ""
echo "📊 Para usar:"
echo "   1. Coloca tus PCAPs en: $DATA_DIR/input/"
echo "   2. Los resultados estarán en: $DATA_DIR/output/"
echo "   3. Ver logs: docker-compose -f $DOCKER_DIR/docker-compose.yml logs -f"
echo ""
echo "🌐 Interfaz web disponible en: http://localhost:8080"