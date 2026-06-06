"""
模拟流量生成器 - 构建通用网络报文结构
"""

import time
import random
from typing import Dict
from app.core.data_loader import get_random_record

# 设备信息库 (仅保留设备类型和MAC用于设备级隔离)
DEVICES = {
    "device_1": {
        "device_type": "智能电视",
        "mac": "00:1A:2B:3C:4D:5E"
    },
    "device_2": {
        "device_type": "扫地机器人",
        "mac": "00:2A:3B:4C:5D:6F"
    },
    "device_3": {
        "device_type": "智能摄像头",
        "mac": "00:3A:4B:5C:6D:7A"
    },
    "device_4": {
        "device_type": "智能音箱",
        "mac": "00:4A:5B:6C:7D:8B"
    }
}

def get_scenario_traffic(scenario: str) -> Dict:
    """
    从数据集中抽取记录并组装为泛化的网络包格式
    """
    if scenario == "normal":
        dev_id = "device_1"
    elif scenario == "botnet":
        dev_id = "device_2"
    elif scenario == "dns_exfil":
        dev_id = "device_3"
    elif scenario == "port_scan":
        dev_id = "device_4"
    else:
        return get_scenario_traffic("normal")

    dev = DEVICES[dev_id]
    
    # 获取通用特征 (五元组 + features_json)
    generic_record = get_random_record(scenario)

    return {
        "device_type": dev["device_type"],
        "src_mac": dev["mac"],
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "scenario": scenario,
        "src_ip": generic_record.get("src_ip", ""),
        "dst_ip": generic_record.get("dst_ip", ""),
        "src_port": generic_record.get("src_port", 0),
        "dst_port": generic_record.get("dst_port", 0),
        "protocol": generic_record.get("protocol", ""),
        "features_json": generic_record.get("features_json", "{}")
    }

def get_all_scenario_names() -> list:
    return ["normal", "botnet", "dns_exfil", "port_scan"]
