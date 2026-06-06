import os
import random
import sys
import json

if getattr(sys, 'frozen', False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

local_dataset = os.path.join(BASE_DIR, "detection+of+iot+botnet+attacks+n+baiot")
if os.path.exists(local_dataset):
    DATASET_ROOT = local_dataset
else:
    DATASET_ROOT = r"f:\I-ought\detection+of+iot+botnet+attacks+n+baiot"

DATA_CACHE = {}

def load_sample_data(filepath, n_lines=100):
    samples = []
    if not os.path.exists(filepath):
        print(f"[Warning] Dataset file not found: {filepath}")
        return samples
    try:
        with open(filepath, 'r') as f:
            header = f.readline().strip().split(',')
            lines = []
            for _ in range(200):
                line = f.readline()
                if not line:
                    break
                lines.append(line.strip().split(','))
            
            selected_lines = random.sample(lines, min(n_lines, len(lines)))
            for line in selected_lines:
                # Convert strings to floats for high-dimensional feature analysis
                row = {}
                for k, v in zip(header, line):
                    try:
                        row[k] = float(v)
                    except ValueError:
                        row[k] = v
                samples.append(row)
    except Exception as e:
        print(f"[Error] Failed to read {filepath}: {e}")
    return samples

def get_random_record(scenario: str, filepath: str = None) -> dict:
    """
    通用特征加载函数。
    读取给定的CSV文件（或使用默认测试数据集），将其转换为通用特征字典。
    """
    if filepath is None:
        # 兜底默认数据集逻辑，但不再向外暴露具体的设备名和专有字段
        if scenario == "normal":
            filepath = os.path.join(DATASET_ROOT, "Ecobee_Thermostat", "benign_traffic.csv")
        elif scenario == "botnet":
            filepath = os.path.join(DATASET_ROOT, "Danmini_Doorbell", "mirai_attacks", "udp.csv")
        elif scenario == "dns_exfil":
            filepath = os.path.join(DATASET_ROOT, "Provision_PT_737E_Security_Camera", "gafgyt_attacks", "combo.csv")
        elif scenario == "port_scan":
            filepath = os.path.join(DATASET_ROOT, "Philips_B120N10_Baby_Monitor", "gafgyt_attacks", "scan.csv")
        else:
            filepath = os.path.join(DATASET_ROOT, "Ecobee_Thermostat", "benign_traffic.csv")

    cache_key = filepath
    
    if cache_key not in DATA_CACHE:
        DATA_CACHE[cache_key] = load_sample_data(filepath, n_lines=100)

    scenario_cache = DATA_CACHE.get(cache_key, [])
    
    if scenario_cache:
        raw_record = random.choice(scenario_cache)
        # 转换为泛化结构
        # 将所有读取到的特征打包进 features_json
        return {
            "src_ip": "192.168.1." + str(random.randint(2, 254)),
            "dst_ip": "1.1.1.1",
            "src_port": random.randint(1024, 65535),
            "dst_port": random.choice([80, 443, 53, 23]),
            "protocol": "TCP" if random.random() > 0.5 else "UDP",
            "features_json": json.dumps(raw_record)
        }
    
    return {
        "src_ip": "192.168.1.100",
        "dst_ip": "1.1.1.1",
        "src_port": 12345,
        "dst_port": 80,
        "protocol": "TCP",
        "features_json": "{}"
    }
