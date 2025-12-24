#!/usr/bin/env python3
"""
Monitor de interfaces de red
Detecta interfaces disponibles y sus estadísticas
"""

import subprocess
import json
import platform
from typing import List, Dict
from dataclasses import dataclass

@dataclass
class NetworkInterface:
    """Información de interfaz de red"""
    name: str
    description: str
    ip_address: str
    mac_address: str
    is_up: bool
    speed_mbps: int
    mtu: int
    packets_rx: int
    packets_tx: int

class InterfaceMonitor:
    """Monitor de interfaces de red"""
    
    def __init__(self):
        self.system = platform.system().lower()
    
    def get_available_interfaces(self) -> List[NetworkInterface]:
        """Obtiene lista de interfaces de red disponibles"""
        
        interfaces = []
        
        if self.system == "linux":
            interfaces = self._get_linux_interfaces()
        elif self.system == "windows":
            interfaces = self._get_windows_interfaces()
        elif self.system == "darwin":  # macOS
            interfaces = self._get_macos_interfaces()
        
        return interfaces
    
    def _get_linux_interfaces(self) -> List[NetworkInterface]:
        """Obtiene interfaces en Linux"""
        interfaces = []
        
        try:
            # Usar ip command
            result = subprocess.run(
                ['ip', '-j', 'addr', 'show'],
                capture_output=True,
                text=True
            )
            
            if result.returncode == 0:
                data = json.loads(result.stdout)
                
                for iface in data:
                    if iface.get('ifname'):
                        ip_addr = ''
                        if iface.get('addr_info'):
                            for addr in iface['addr_info']:
                                if addr.get('family') == 'inet':
                                    ip_addr = addr.get('local', '')
                                    break
                        
                        interface = NetworkInterface(
                            name=iface.get('ifname', ''),
                            description=iface.get('ifname', ''),
                            ip_address=ip_addr,
                            mac_address=iface.get('address', ''),
                            is_up=iface.get('operstate') == 'UP',
                            speed_mbps=0,  # Requeriría ethtool
                            mtu=iface.get('mtu', 1500),
                            packets_rx=iface.get('stats64', {}).get('rx', {}).get('packets', 0),
                            packets_tx=iface.get('stats64', {}).get('tx', {}).get('packets', 0)
                        )
                        interfaces.append(interface)
            
        except Exception as e:
            print(f"Error obteniendo interfaces Linux: {e}")
        
        return interfaces
    
    def _get_windows_interfaces(self) -> List[NetworkInterface]:
        """Obtiene interfaces en Windows"""
        interfaces = []
        
        try:
            # Usar PowerShell
            ps_script = '''
            Get-NetAdapter | Select-Object Name, InterfaceDescription, 
                Status, MacAddress, LinkSpeed | ConvertTo-Json
            '''
            
            result = subprocess.run(
                ['powershell', '-Command', ps_script],
                capture_output=True,
                text=True,
                shell=True
            )
            
            if result.returncode == 0:
                data = json.loads(result.stdout)
                
                for iface in data:
                    interface = NetworkInterface(
                        name=iface.get('Name', ''),
                        description=iface.get('InterfaceDescription', ''),
                        ip_address='',  # Requeriría comando adicional
                        mac_address=iface.get('MacAddress', ''),
                        is_up=iface.get('Status') == 'Up',
                        speed_mbps=self._parse_windows_speed(iface.get('LinkSpeed', '')),
                        mtu=1500,
                        packets_rx=0,
                        packets_tx=0
                    )
                    interfaces.append(interface)
        
        except Exception as e:
            print(f"Error obteniendo interfaces Windows: {e}")
        
        return interfaces
    
    def _parse_windows_speed(self, speed_str: str) -> int:
        """Parsea la velocidad de Windows (ej: '1 Gbps') a Mbps"""
        if not speed_str:
            return 0
        
        try:
            if 'Gbps' in speed_str:
                return int(float(speed_str.replace(' Gbps', '')) * 1000)
            elif 'Mbps' in speed_str:
                return int(float(speed_str.replace(' Mbps', '')))
            else:
                return 0
        except:
            return 0
    
    def _get_macos_interfaces(self) -> List[NetworkInterface]:
        """Obtiene interfaces en macOS"""
        interfaces = []
        
        try:
            # Usar networksetup
            result = subprocess.run(
                ['networksetup', '-listallhardwareports'],
                capture_output=True,
                text=True
            )
            
            if result.returncode == 0:
                lines = result.stdout.split('\n')
                current_iface = None
                
                for line in lines:
                    if 'Hardware Port:' in line:
                        if current_iface:
                            interfaces.append(current_iface)
                        port_name = line.split(': ')[1]
                        current_iface = NetworkInterface(
                            name='',
                            description=port_name,
                            ip_address='',
                            mac_address='',
                            is_up=False,
                            speed_mbps=0,
                            mtu=1500,
                            packets_rx=0,
                            packets_tx=0
                        )
                    elif 'Device:' in line and current_iface:
                        current_iface.name = line.split(': ')[1]
        
        except Exception as e:
            print(f"Error obteniendo interfaces macOS: {e}")
        
        return interfaces
    
    def get_interface_traffic(self, interface_name: str) -> Dict:
        """Obtiene estadísticas de tráfico de una interfaz"""
        
        try:
            if self.system == "linux":
                return self._get_linux_traffic(interface_name)
            else:
                return {"error": "No implementado para este sistema"}
                
        except Exception as e:
            return {"error": str(e)}
    
    def _get_linux_traffic(self, interface_name: str) -> Dict:
        """Obtiene tráfico en Linux"""
        try:
            with open(f'/sys/class/net/{interface_name}/statistics/rx_bytes', 'r') as f:
                rx_bytes = int(f.read().strip())
            
            with open(f'/sys/class/net/{interface_name}/statistics/tx_bytes', 'r') as f:
                tx_bytes = int(f.read().strip())
            
            with open(f'/sys/class/net/{interface_name}/statistics/rx_packets', 'r') as f:
                rx_packets = int(f.read().strip())
            
            with open(f'/sys/class/net/{interface_name}/statistics/tx_packets', 'r') as f:
                tx_packets = int(f.read().strip())
            
            return {
                'interface': interface_name,
                'rx_bytes': rx_bytes,
                'tx_bytes': tx_bytes,
                'rx_packets': rx_packets,
                'tx_packets': tx_packets,
                'rx_bytes_per_sec': 0,  # Se calcularía con muestreo temporal
                'tx_bytes_per_sec': 0
            }
            
        except Exception as e:
            return {"error": str(e)}
    
    def select_best_interface(self) -> str:
        """Selecciona la mejor interfaz para captura"""
        interfaces = self.get_available_interfaces()
        
        if not interfaces:
            return "eth0"  # Predeterminado
        
        # Priorizar interfaces cableadas y activas
        wired_keywords = ['eth', 'enp', 'eno', 'ens']
        
        for iface in interfaces:
            if iface.is_up:
                # Preferir cableadas
                for keyword in wired_keywords:
                    if keyword in iface.name.lower():
                        return iface.name
        
        # Si no hay cableadas, usar la primera activa
        for iface in interfaces:
            if iface.is_up:
                return iface.name
        
        # Último recurso
        return interfaces[0].name if interfaces else "lo"  # loopback