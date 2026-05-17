"""
模拟数据模块
提供模拟流量数据生成器与内存存储
"""

# 内存数据库 - 存储流量日志
traffic_logs = []


def get_mock_traffic_batch() -> list:
    """
    获取一批模拟流量数据（4条测试数据）
    
    返回:
        包含4条流量记录的列表，每条记录包含设备类型和网络五元组信息
    """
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