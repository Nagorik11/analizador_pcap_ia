"""
Generador de visualizaciones para el análisis de PCAP
"""

import matplotlib.pyplot as plt
import seaborn as sns
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import pandas as pd
import numpy as np
from pathlib import Path
from datetime import datetime
from typing import Dict, List
import networkx as nx
from collections import Counter
import json

from config.settings import Config

class Visualizer:
    """Genera visualizaciones a partir de datos de PCAP"""
    
    def __init__(self, pcap_data: Dict):
        self.pcap_data = pcap_data
        self.output_dir = Config.OUTPUT_DIR / "plots" / datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
    def generate_all_visualizations(self) -> Dict:
        """Genera todas las visualizaciones disponibles"""
        
        print("🎨 Generando visualizaciones...")
        
        results = {
            "protocol_distribution": self.create_protocol_distribution_chart(),
            "traffic_timeline": self.create_traffic_timeline_chart(),
            "top_talkers": self.create_top_talkers_chart(),
            "port_heatmap": self.create_port_heatmap(),
            "network_graph": self.create_network_graph(),
            "security_alerts": self.create_security_alerts_chart(),
            "interactive_dashboard": self.create_interactive_dashboard()
        }
        
        print(f"✅ Visualizaciones guardadas en: {self.output_dir}")
        return results
    
    def create_protocol_distribution_chart(self) -> str:
        """Crea un gráfico de distribución de protocolos"""
        
        proto_data = self.pcap_data.get('summary', {}).get('protocol_distribution', {})
        if not proto_data:
            return ""
        
        # Preparar datos
        df = pd.DataFrame(list(proto_data.items()), columns=['Protocolo', 'Paquetes'])
        df = df.sort_values('Paquetes', ascending=False)
        
        # Crear gráfico con matplotlib
        plt.figure(figsize=(12, 8))
        
        # Gráfico de barras
        bars = plt.barh(df['Protocolo'][:15], df['Paquetes'][:15], color=plt.cm.Set3(np.arange(len(df[:15]))))
        
        # Añadir valores
        for bar in bars:
            width = bar.get_width()
            plt.text(width + max(df['Paquetes'])/100, bar.get_y() + bar.get_height()/2,
                    f'{int(width):,}', ha='left', va='center', fontsize=9)
        
        plt.xlabel('Número de Paquetes', fontsize=12)
        plt.title('Distribución de Protocolos de Red', fontsize=14, fontweight='bold')
        plt.grid(axis='x', alpha=0.3)
        plt.tight_layout()
        
        filename = self.output_dir / "protocol_distribution.png"
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        # Crear versión interactiva con Plotly
        fig = px.pie(df.head(10), values='Paquetes', names='Protocolo',
                    title='Distribución de Protocolos (Top 10)',
                    color_discrete_sequence=px.colors.qualitative.Set3)
        
        filename_interactive = self.output_dir / "protocol_distribution_interactive.html"
        fig.write_html(str(filename_interactive))
        
        return str(filename)
    
    def create_traffic_timeline_chart(self) -> str:
        """Crea una línea de tiempo del tráfico"""
        
        detailed_data = self.pcap_data.get('detailed_data', [])
        if not detailed_data:
            return ""
        
        df = pd.DataFrame(detailed_data)
        
        if 'timestamp' not in df.columns or len(df) < 2:
            return ""
        
        try:
            # Convertir timestamps
            df['timestamp_dt'] = pd.to_datetime(df['timestamp'])
            df.set_index('timestamp_dt', inplace=True)
            
            # Resample por minuto
            traffic_series = df.resample('1min').size()
            
            # Crear gráfico
            plt.figure(figsize=(15, 6))
            
            plt.plot(traffic_series.index, traffic_series.values, 
                    linewidth=2, color='steelblue', marker='o', markersize=4)
            
            # Resaltar picos
            mean_traffic = traffic_series.mean()
            std_traffic = traffic_series.std()
            
            # Marcar anomalías (2 desviaciones estándar)
            anomalies = traffic_series[traffic_series > mean_traffic + 2*std_traffic]
            if not anomalies.empty:
                plt.scatter(anomalies.index, anomalies.values, 
                          color='red', s=100, zorder=5, 
                          label='Picos anómalos')
            
            plt.xlabel('Tiempo', fontsize=12)
            plt.ylabel('Paquetes por minuto', fontsize=12)
            plt.title('Línea de Tiempo del Tráfico de Red', fontsize=14, fontweight='bold')
            plt.grid(True, alpha=0.3)
            plt.legend()
            plt.xticks(rotation=45)
            plt.tight_layout()
            
            filename = self.output_dir / "traffic_timeline.png"
            plt.savefig(filename, dpi=300, bbox_inches='tight')
            plt.close()
            
            return str(filename)
            
        except Exception as e:
            print(f"⚠️ Error creando timeline: {e}")
            return ""
    
    def create_top_talkers_chart(self) -> str:
        """Crea gráfico de los hosts más activos"""
        
        from collections import Counter
        
        src_counter = Counter()
        dst_counter = Counter()
        
        for packet in self.pcap_data.get('detailed_data', []):
            if 'src_ip' in packet:
                src_counter[packet['src_ip']] += 1
            if 'dst_ip' in packet:
                dst_counter[packet['dst_ip']] += 1
        
        # Tomar top 10 de cada uno
        top_sources = src_counter.most_common(10)
        top_destinations = dst_counter.most_common(10)
        
        if not top_sources and not top_destinations:
            return ""
        
        # Crear subplots
        fig, axes = plt.subplots(1, 2, figsize=(16, 8))
        
        # Gráfico de fuentes
        if top_sources:
            sources, counts = zip(*top_sources)
            axes[0].barh(range(len(sources)), counts, color='skyblue')
            axes[0].set_yticks(range(len(sources)))
            axes[0].set_yticklabels(sources, fontsize=9)
            axes[0].set_xlabel('Número de Paquetes', fontsize=11)
            axes[0].set_title('Top 10 Fuentes de Tráfico', fontsize=12, fontweight='bold')
            axes[0].grid(axis='x', alpha=0.3)
            
            # Añadir valores
            for i, count in enumerate(counts):
                axes[0].text(count + max(counts)/50, i, f'{count:,}', 
                           va='center', fontsize=9)
        
        # Gráfico de destinos
        if top_destinations:
            destinations, counts = zip(*top_destinations)
            axes[1].barh(range(len(destinations)), counts, color='lightcoral')
            axes[1].set_yticks(range(len(destinations)))
            axes[1].set_yticklabels(destinations, fontsize=9)
            axes[1].set_xlabel('Número de Paquetes', fontsize=11)
            axes[1].set_title('Top 10 Destinos de Tráfico', fontsize=12, fontweight='bold')
            axes[1].grid(axis='x', alpha=0.3)
            
            # Añadir valores
            for i, count in enumerate(counts):
                axes[1].text(count + max(counts)/50, i, f'{count:,}', 
                           va='center', fontsize=9)
        
        plt.suptitle('Hosts Más Activos en la Red', fontsize=14, fontweight='bold')
        plt.tight_layout()
        
        filename = self.output_dir / "top_talkers.png"
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        return str(filename)
    
    def create_port_heatmap(self) -> str:
        """Crea un heatmap de actividad de puertos"""
        
        port_data = []
        for packet in self.pcap_data.get('detailed_data', []):
            if 'dst_port' in packet and 'src_ip' in packet:
                port_data.append({
                    'src_ip': packet['src_ip'],
                    'dst_port': packet['dst_port']
                })
        
        if not port_data:
            return ""
        
        df = pd.DataFrame(port_data)
        
        # Agrupar por IP y puerto
        heatmap_data = df.groupby(['src_ip', 'dst_port']).size().unstack(fill_value=0)
        
        # Tomar solo los puertos más comunes
        top_ports = df['dst_port'].value_counts().head(15).index
        heatmap_data = heatmap_data[top_ports]
        
        # Tomar solo las IPs más activas
        top_ips = df['src_ip'].value_counts().head(15).index
        heatmap_data = heatmap_data.loc[top_ips]
        
        # Crear heatmap
        plt.figure(figsize=(14, 10))
        
        # Usar seaborn para mejor visualización
        sns.heatmap(heatmap_data, 
                   cmap='YlOrRd',
                   annot=True, 
                   fmt='g',
                   cbar_kws={'label': 'Número de Conexiones'},
                   linewidths=0.5,
                   linecolor='gray')
        
        plt.title('Heatmap de Actividad: IPs vs Puertos', fontsize=14, fontweight='bold')
        plt.xlabel('Puerto Destino', fontsize=12)
        plt.ylabel('IP Origen', fontsize=12)
        plt.xticks(rotation=45)
        plt.tight_layout()
        
        filename = self.output_dir / "port_heatmap.png"
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        return str(filename)
    
    def create_network_graph(self) -> str:
        """Crea un gráfico de red interactivo"""
        
        network_data = self.pcap_data.get('network_graph', {})
        nodes = network_data.get('nodes', [])
        edges = network_data.get('edges', [])
        
        if not nodes or not edges:
            return ""
        
        # Crear grafo de NetworkX
        G = nx.Graph()
        
        # Añadir nodos
        for node in nodes:
            G.add_node(node)
        
        # Añadir aristas con pesos
        edge_weights = {}
        for edge in edges:
            source = edge.get('source')
            target = edge.get('target')
            if source and target:
                key = (source, target)
                edge_weights[key] = edge_weights.get(key, 0) + 1
        
        for (source, target), weight in edge_weights.items():
            G.add_edge(source, target, weight=weight)
        
        # Crear figura
        plt.figure(figsize=(14, 10))
        
        # Layout del grafo
        pos = nx.spring_layout(G, k=2, iterations=50)
        
        # Calcular tamaños de nodo basados en grado
        node_sizes = [G.degree(node) * 300 for node in G.nodes()]
        
        # Calcular grosores de aristas basados en peso
        edge_widths = [G[u][v].get('weight', 1) * 0.5 for u, v in G.edges()]
        
        # Dibujar el grafo
        nx.draw_networkx_nodes(G, pos, 
                              node_size=node_sizes,
                              node_color='lightblue',
                              alpha=0.8,
                              linewidths=2)
        
        nx.draw_networkx_edges(G, pos,
                              width=edge_widths,
                              alpha=0.5,
                              edge_color='gray')
        
        # Etiquetas
        nx.draw_networkx_labels(G, pos, 
                               font_size=9,
                               font_weight='bold')
        
        plt.title('Mapa de Conexiones de Red', fontsize=14, fontweight='bold')
        plt.axis('off')
        plt.tight_layout()
        
        filename = self.output_dir / "network_graph.png"
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        # Crear versión interactiva con Plotly
        self._create_interactive_network_graph(G, edge_weights)
        
        return str(filename)
    
    def _create_interactive_network_graph(self, G, edge_weights):
        """Crea un gráfico de red interactivo con Plotly"""
        
        if len(G.nodes()) == 0:
            return ""
        
        # Obtener posiciones
        pos = nx.spring_layout(G, k=2, iterations=50)
        
        # Preparar datos para Plotly
        edge_x = []
        edge_y = []
        edge_text = []
        
        for edge in G.edges():
            x0, y0 = pos[edge[0]]
            x1, y1 = pos[edge[1]]
            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])
            
            weight = edge_weights.get(edge, 1)
            edge_text.append(f"{edge[0]} ↔ {edge[1]}<br>Conexiones: {weight}")
        
        # Trazas de aristas
        edge_trace = go.Scatter(
            x=edge_x, y=edge_y,
            line=dict(width=1, color='#888'),
            hoverinfo='text',
            mode='lines',
            text=edge_text,
            hoverlabel=dict(bgcolor='white', font_size=12)
        )
        
        # Preparar nodos
        node_x = []
        node_y = []
        node_text = []
        node_size = []
        
        for node in G.nodes():
            x, y = pos[node]
            node_x.append(x)
            node_y.append(y)
            
            degree = G.degree(node)
            node_size.append(degree * 10)
            node_text.append(f"IP: {node}<br>Conexiones: {degree}")
        
        # Trazas de nodos
        node_trace = go.Scatter(
            x=node_x, y=node_y,
            mode='markers+text',
            hoverinfo='text',
            text=[node[:15] + "..." if len(node) > 15 else node for node in G.nodes()],
            textposition="top center",
            marker=dict(
                showscale=True,
                colorscale='YlGnBu',
                size=node_size,
                colorbar=dict(
                    thickness=15,
                    title='Conexiones del Nodo',
                    xanchor='left',
                    titleside='right'
                ),
                line_width=2
            ),
            textfont=dict(size=10),
            hovertext=node_text
        )
        
        # Crear figura
        fig = go.Figure(data=[edge_trace, node_trace],
                       layout=go.Layout(
                           title='<b>Mapa Interactivo de la Red</b>',
                           titlefont_size=16,
                           showlegend=False,
                           hovermode='closest',
                           margin=dict(b=20, l=5, r=5, t=40),
                           xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                           yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
                           plot_bgcolor='white'
                       ))
        
        filename = self.output_dir / "network_graph_interactive.html"
        fig.write_html(str(filename))
        
        return str(filename)
    
    def create_security_alerts_chart(self) -> str:
        """Crea gráfico de alertas de seguridad por severidad"""
        
        alerts = self.pcap_data.get('alerts', [])
        if not alerts:
            return ""
        
        # Contar alertas por severidad
        severity_counts = Counter([alert.get('severity', 'MEDIUM') for alert in alerts])
        
        # Ordenar por severidad
        severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
        labels = [s for s in severity_order if s in severity_counts]
        values = [severity_counts[s] for s in labels]
        
        # Colores por severidad
        colors = ['#ff4444', '#ff8800', '#ffbb33', '#00C851']
        
        # Crear gráfico de barras
        plt.figure(figsize=(10, 6))
        
        bars = plt.bar(labels, values, color=colors, edgecolor='black', linewidth=1.5)
        
        # Añadir valores encima de las barras
        for bar in bars:
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{int(height)}', ha='center', va='bottom', fontweight='bold')
        
        plt.xlabel('Nivel de Severidad', fontsize=12)
        plt.ylabel('Número de Alertas', fontsize=12)
        plt.title('Distribución de Alertas de Seguridad', fontsize=14, fontweight='bold')
        plt.grid(axis='y', alpha=0.3)
        plt.tight_layout()
        
        filename = self.output_dir / "security_alerts.png"
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        # Crear gráfico de dona para visualización alternativa
        fig, ax = plt.subplots(figsize=(8, 8))
        
        wedges, texts, autotexts = ax.pie(values, labels=labels, colors=colors,
                                         autopct='%1.1f%%', startangle=90,
                                         wedgeprops=dict(width=0.3, edgecolor='w'))
        
        # Mejorar etiquetas
        for autotext in autotexts:
            autotext.set_color('white')
            autotext.set_fontweight('bold')
        
        plt.title('Alertas de Seguridad por Severidad', fontsize=14, fontweight='bold')
        
        filename_donut = self.output_dir / "security_alerts_donut.png"
        plt.savefig(filename_donut, dpi=300, bbox_inches='tight')
        plt.close()
        
        return str(filename)
    
    def create_interactive_dashboard(self) -> str:
        """Crea un dashboard interactivo con todas las visualizaciones"""
        
        # Crear figura con subplots
        fig = make_subplots(
            rows=3, cols=2,
            subplot_titles=('Distribución de Protocolos', 'Línea de Tiempo',
                          'Top Fuentes de Tráfico', 'Top Destinos',
                          'Alertas por Severidad', 'Actividad de Puertos'),
            specs=[[{"type": "pie"}, {"type": "scatter"}],
                   [{"type": "bar"}, {"type": "bar"}],
                   [{"type": "bar"}, {"type": "heatmap"}]]
        )
        
        # 1. Distribución de protocolos
        proto_data = self.pcap_data.get('summary', {}).get('protocol_distribution', {})
        if proto_data:
            df_proto = pd.DataFrame(list(proto_data.items()), columns=['Protocolo', 'Paquetes'])
            df_proto = df_proto.sort_values('Paquetes', ascending=False).head(10)
            
            fig.add_trace(
                go.Pie(labels=df_proto['Protocolo'], values=df_proto['Paquetes'],
                      name="Protocolos", hole=0.3),
                row=1, col=1
            )
        
        # 2. Línea de tiempo (simplificada)
        detailed_data = self.pcap_data.get('detailed_data', [])
        if detailed_data and len(detailed_data) > 1:
            try:
                df = pd.DataFrame(detailed_data)
                if 'timestamp' in df.columns:
                    df['timestamp_dt'] = pd.to_datetime(df['timestamp'])
                    timeline = df.set_index('timestamp_dt').resample('1min').size()
                    
                    fig.add_trace(
                        go.Scatter(x=timeline.index, y=timeline.values,
                                  mode='lines+markers', name='Tráfico',
                                  line=dict(color='blue', width=2)),
                        row=1, col=2
                    )
            except:
                pass
        
        # 3. Top fuentes
        from collections import Counter
        src_counter = Counter()
        for packet in detailed_data:
            if 'src_ip' in packet:
                src_counter[packet['src_ip']] += 1
        
        if src_counter:
            top_sources = src_counter.most_common(8)
            sources, counts = zip(*top_sources)
            
            fig.add_trace(
                go.Bar(x=list(sources), y=list(counts), name='Fuentes',
                      marker_color='skyblue'),
                row=2, col=1
            )
        
        # 4. Top destinos
        dst_counter = Counter()
        for packet in detailed_data:
            if 'dst_ip' in packet:
                dst_counter[packet['dst_ip']] += 1
        
        if dst_counter:
            top_dests = dst_counter.most_common(8)
            dests, counts = zip(*top_dests)
            
            fig.add_trace(
                go.Bar(x=list(dests), y=list(counts), name='Destinos',
                      marker_color='lightcoral'),
                row=2, col=2
            )
        
        # 5. Alertas por severidad
        alerts = self.pcap_data.get('alerts', [])
        if alerts:
            severity_counts = Counter([alert.get('severity', 'MEDIUM') for alert in alerts])
            severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
            
            labels = [s for s in severity_order if s in severity_counts]
            values = [severity_counts[s] for s in labels]
            
            colors = ['#ff4444', '#ff8800', '#ffbb33', '#00C851']
            
            fig.add_trace(
                go.Bar(x=labels, y=values, name='Alertas',
                      marker_color=colors),
                row=3, col=1
            )
        
        # 6. Heatmap de puertos (simplificado)
        port_data = []
        for packet in detailed_data[:100]:  # Muestra para el heatmap
            if 'dst_port' in packet and 'src_ip' in packet:
                port_data.append({
                    'src_ip': packet['src_ip'],
                    'dst_port': packet['dst_port']
                })
        
        if port_data:
            df_ports = pd.DataFrame(port_data)
            
            # Preparar datos para heatmap
            try:
                heatmap_data = df_ports.groupby(['src_ip', 'dst_port']).size().unstack(fill_value=0)
                
                # Tomar solo los más comunes
                top_ips = df_ports['src_ip'].value_counts().head(10).index
                top_ports = df_ports['dst_port'].value_counts().head(10).index
                
                heatmap_data = heatmap_data.loc[top_ips, top_ports]
                
                fig.add_trace(
                    go.Heatmap(z=heatmap_data.values,
                              x=heatmap_data.columns.astype(str),
                              y=heatmap_data.index,
                              colorscale='YlOrRd',
                              name='Puertos'),
                    row=3, col=2
                )
            except:
                pass
        
        # Actualizar layout
        fig.update_layout(
            height=1200,
            showlegend=False,
            title_text="Dashboard de Análisis de Red",
            title_font_size=20
        )
        
        # Actualizar ejes
        fig.update_xaxes(tickangle=45, row=2, col=1)
        fig.update_xaxes(tickangle=45, row=2, col=2)
        
        # Guardar dashboard
        filename = self.output_dir / "interactive_dashboard.html"
        fig.write_html(str(filename))
        
        return str(filename)
    
    def generate_summary_image(self) -> str:
        """Genera una imagen de resumen con múltiples gráficos"""
        
        fig, axes = plt.subplots(2, 2, figsize=(16, 12))
        
        # 1. Protocolos (arriba izquierda)
        proto_data = self.pcap_data.get('summary', {}).get('protocol_distribution', {})
        if proto_data:
            df_proto = pd.DataFrame(list(proto_data.items()), columns=['Protocolo', 'Paquetes'])
            df_proto = df_proto.sort_values('Paquetes', ascending=False).head(8)
            
            axes[0, 0].barh(df_proto['Protocolo'], df_proto['Paquetes'], color='lightblue')
            axes[0, 0].set_title('Top Protocolos', fontweight='bold')
            axes[0, 0].set_xlabel('Paquetes')
        
        # 2. Alertas por severidad (arriba derecha)
        alerts = self.pcap_data.get('alerts', [])
        if alerts:
            from collections import Counter
            severity_counts = Counter([alert.get('severity', 'MEDIUM') for alert in alerts])
            severity_order = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
            
            labels = [s for s in severity_order if s in severity_counts]
            values = [severity_counts[s] for s in labels]
            colors = ['red', 'orange', 'yellow', 'green']
            
            axes[0, 1].bar(labels, values, color=colors, edgecolor='black')
            axes[0, 1].set_title('Alertas por Severidad', fontweight='bold')
            axes[0, 1].set_ylabel('Número de Alertas')
            
            for i, v in enumerate(values):
                axes[0, 1].text(i, v + 0.1, str(v), ha='center', fontweight='bold')
        
        # 3. Top IPs (abajo izquierda)
        detailed_data = self.pcap_data.get('detailed_data', [])
        if detailed_data:
            from collections import Counter
            ip_counter = Counter()
            for packet in detailed_data:
                if 'src_ip' in packet:
                    ip_counter[packet['src_ip']] += 1
            
            if ip_counter:
                top_ips = ip_counter.most_common(6)
                ips, counts = zip(*top_ips)
                
                # Acortar IPs para visualización
                short_ips = [ip[:15] + "..." if len(ip) > 15 else ip for ip in ips]
                
                axes[1, 0].bar(short_ips, counts, color='lightgreen')
                axes[1, 0].set_title('IPs Más Activas', fontweight='bold')
                axes[1, 0].set_ylabel('Conexiones')
                axes[1, 0].tick_params(axis='x', rotation=45)
        
        # 4. Información de resumen (abajo derecha)
        exec_summary = self.pcap_data.get('summary', {}).get('executive_summary', {})
        
        summary_text = f"""
        Resumen del Análisis
        
        Archivo: {exec_summary.get('filename', 'N/A')}
        Paquetes: {exec_summary.get('total_packets_processed', 0)}
        Alertas: {exec_summary.get('total_alerts', 0)}
        Críticas: {exec_summary.get('critical_alerts', 0)}
        
        Hallazgos principales:
        """
        
        for finding in exec_summary.get('main_findings', [])[:3]:
            summary_text += f"\n• {finding}"
        
        axes[1, 1].axis('off')
        axes[1, 1].text(0.1, 0.9, summary_text, fontsize=11, 
                       verticalalignment='top', fontfamily='monospace')
        
        plt.suptitle('Resumen Visual del Análisis de PCAP', fontsize=16, fontweight='bold')
        plt.tight_layout()
        
        filename = self.output_dir / "summary_dashboard.png"
        plt.savefig(filename, dpi=300, bbox_inches='tight')
        plt.close()
        
        return str(filename)