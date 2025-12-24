# Dockerfile para captura en tiempo real
FROM python:3.11-slim

# Instalar herramientas de captura y análisis
RUN apt-get update && apt-get install -y \
    tshark \
    tcpdump \
    wireshark-common \
    iproute2 \
    net-tools \
    curl \
    vim \
    && rm -rf /var/lib/apt/lists/*

# Configurar permisos para captura sin root
RUN groupadd -r wireshark && \
    usermod -a -G wireshark root && \
    chgrp wireshark /usr/bin/dumpcap && \
    chmod 4750 /usr/bin/dumpcap

# Crear usuario de aplicación
RUN useradd -m -u 1000 -s /bin/bash analyzer
USER analyzer
WORKDIR /home/analyzer/app

# Copiar dependencias
COPY --chown=analyzer:analyzer requirements.txt .
RUN pip install --user --no-cache-dir -r requirements.txt

# Copiar aplicación
COPY --chown=analyzer:analyzer . .

# Directorios de datos
RUN mkdir -p /home/analyzer/data/captures /home/analyzer/data/reports

# Script de inicio
COPY docker/entrypoint_realtime.sh /home/analyzer/entrypoint.sh
RUN chmod +x /home/analyzer/entrypoint.sh

# Variables de entorno
ENV PYTHONPATH=/home/analyzer/app
ENV PATH="/home/analyzer/.local/bin:${PATH}"

# Puerto para API (opcional)
EXPOSE 8080

# Punto de entrada
ENTRYPOINT ["/home/analyzer/entrypoint.sh"]
CMD ["python", "main_realtime.py", "--help"]