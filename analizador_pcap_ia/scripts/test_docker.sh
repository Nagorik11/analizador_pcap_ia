#!/bin/bash
# Pruebas del entorno Docker

echo "🧪 Probando entorno Docker..."

# Probar construcción
echo "1. Probando construcción de imagen..."
docker build -f docker/Dockerfile -t test-pcap-analyzer .

# Probar ejecución básica
echo "2. Probando ejecución básica..."
docker run --rm test-pcap-analyzer --help

# Probar con PCAP de ejemplo
echo "3. Probando con PCAP de ejemplo..."
wget -q https://www.malware-traffic-analysis.net/2023/01/30/2023-01-30-traffic-analysis-exercise.pcap \
     -O data/input/test.pcap

docker run --rm \
  -v $(pwd)/data/input:/home/analyzer/data/input:ro \
  -v $(pwd)/data/output:/home/analyzer/data/output \
  -e GEMINI_API_KEY="$GEMINI_API_KEY" \
  test-pcap-analyzer /home/analyzer/data/input/test.pcap --format txt

echo "✅ Pruebas completadas!"
ls -la data/output/