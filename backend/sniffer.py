import threading
import time
from typing import Optional, List, Dict

try:
    from scapy.all import sniff, get_if_list, get_if_addr, Ether, IP, TCP, UDP
    from scapy.packet import Packet
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    Packet = None


DEVICE_TYPE_MAP = {
    "00:1A:2B": "智能电视",
    "00:2A:3B": "扫地机器人",
    "00:3A:4B": "智能摄像头",
    "00:4A:5B": "智能音箱",
    "00:5A:6B": "智能空调",
    "00:6A:7B": "智能门锁"
}


class PacketSniffer:
    def __init__(self):
        self.captured_traffic: List[Dict] = []
        self.traffic_lock = threading.Lock()
        self.sniffing_active = False
        self.sniff_thread: Optional[threading.Thread] = None

    def identify_device_type(self, src_mac: str) -> str:
        for prefix, device_type in DEVICE_TYPE_MAP.items():
            if src_mac.startswith(prefix):
                return device_type
        return "未知设备"

    def parse_packet(self, packet: Packet) -> Optional[Dict]:
        try:
            if not IP in packet:
                return None

            if TCP in packet:
                transport = TCP
                protocol = "TCP"
            elif UDP in packet:
                transport = UDP
                protocol = "UDP"
            else:
                return None

            ether = Ether in packet
            src_mac = packet[Ether].src if ether else "00:00:00:00:00:00"
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            dst_port = packet[transport].dport
            packet_size = len(packet)

            device_type = self.identify_device_type(src_mac)

            return {
                "device_type": device_type,
                "src_mac": src_mac,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "dst_port": dst_port,
                "protocol": protocol,
                "size": packet_size,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
            }
        except Exception:
            return None

    def packet_callback(self, packet: Packet):
        parsed = self.parse_packet(packet)
        if parsed:
            with self.traffic_lock:
                self.captured_traffic.append(parsed)
                if len(self.captured_traffic) > 1000:
                    self.captured_traffic.pop(0)

    def start_sniffing(self, interface: Optional[str] = None):
        if not SCAPY_AVAILABLE:
            print("[WARNING] Scapy not available, cannot capture traffic")
            return False

        if self.sniffing_active:
            print("[INFO] Traffic capture already active")
            return False

        self.sniffing_active = True

        def _sniff():
            try:
                if interface:
                    sniff(prn=self.packet_callback, store=0, iface=interface)
                else:
                    sniff(prn=self.packet_callback, store=0)
            except Exception as e:
                print(f"[ERROR] Sniffing error: {e}")
            finally:
                self.sniffing_active = False

        self.sniff_thread = threading.Thread(target=_sniff, daemon=True)
        self.sniff_thread.start()
        print(f"[INFO] Started traffic capture on {interface if interface else 'all interfaces'}")
        return True

    def stop_sniffing(self):
        self.sniffing_active = False
        print("[INFO] Stopped traffic capture")
        return True

    def get_captured_traffic(self, count: int = 20) -> List[Dict]:
        with self.traffic_lock:
            return self.captured_traffic[-count:] if len(self.captured_traffic) > count else self.captured_traffic.copy()

    def get_status(self) -> Dict:
        return {
            "capture_active": self.sniffing_active,
            "captured_count": len(self.captured_traffic),
            "scapy_available": SCAPY_AVAILABLE
        }

    def get_interfaces(self) -> Dict:
        if not SCAPY_AVAILABLE:
            return {
                "available": False,
                "interfaces": []
            }

        try:
            interfaces = []
            for iface in get_if_list():
                try:
                    addr = get_if_addr(iface)
                except:
                    addr = "N/A"
                interfaces.append({
                    "name": iface,
                    "address": addr
                })

            return {
                "available": True,
                "interfaces": interfaces
            }
        except Exception as e:
            return {
                "available": False,
                "error": str(e),
                "interfaces": []
            }


sniffer = PacketSniffer()


def get_mock_traffic_batch() -> List[Dict]:
    return [
        {
            "device_type": "智能电视",
            "src_mac": "00:1A:2B:3C:4D:5E",
            "src_ip": "192.168.1.101",
            "dst_ip": "203.0.113.50",
            "dst_port": 443,
            "protocol": "TCP",
            "size": 1500,
            "timestamp": "2024-01-15 10:30:00"
        },
        {
            "device_type": "智能电视",
            "src_mac": "00:1A:2B:3C:4D:5E",
            "src_ip": "192.168.1.101",
            "dst_ip": "8.8.8.8",
            "dst_port": 53,
            "protocol": "UDP",
            "size": 64,
            "timestamp": "2024-01-15 10:30:05"
        },
        {
            "device_type": "扫地机器人",
            "src_mac": "00:2A:3B:4C:5D:6F",
            "src_ip": "192.168.1.102",
            "dst_ip": "222.123.45.67",
            "dst_port": 4444,
            "protocol": "TCP",
            "size": 65535,
            "timestamp": "2024-01-15 10:30:10"
        },
        {
            "device_type": "智能摄像头",
            "src_mac": "00:3A:4B:5C:6D:7G",
            "src_ip": "192.168.1.103",
            "dst_ip": "45.78.234.11",
            "dst_port": 8080,
            "protocol": "TCP",
            "size": 102400,
            "timestamp": "2024-01-15 10:30:15"
        }
    ]