"""
联邦学习模拟模块 - 模拟边缘节点与云端聚合中心的模型同步
"""

import asyncio
import hashlib
import time
import json
from typing import Dict, Generator
from app.db.edge_db import edge_db


async def simulate_federated_sync() -> Generator[str, None, Dict]:
    """
    模拟联邦学习同步流程
    
    流程: 读取本地SQLite特征 → 提取模型参数 → 生成本地模型哈希
         → 上传云端 → 云端聚合 → 下发全局模型
    
    Yields:
        各阶段的进度描述字符串
    
    Returns:
        同步结果字典
    """
    yield "[联邦学习] 🔄 启动边缘节点模型同步..."
    await asyncio.sleep(0.8)

    # 步骤1: 读取本地特征数据
    yield "[联邦学习] 📂 正在从边缘 SQLite 数据库读取本地特征..."
    await asyncio.sleep(0.6)

    features = edge_db.get_all_features(limit=1000)
    feature_count = len(features)

    if feature_count == 0:
        yield "[联邦学习] ⚠️ 本地特征库为空，使用初始随机权重"
        feature_count = 1

    yield f"[联邦学习] 📊 已读取 {feature_count} 条本地特征记录"
    await asyncio.sleep(0.5)

    # 步骤2: 特征降维与模型参数提取
    yield "[联邦学习] 🔬 正在基于 features_json 进行特征降维与参数提取..."

    anomaly_count = edge_db.get_anomaly_count()
    normal_count = feature_count - anomaly_count

    # 动态聚合 JSON 中的所有数值特征
    agg_features = {}
    valid_count = 0
    for f in features:
        try:
            f_json = json.loads(f.get("features_json", "{}"))
            for k, v in f_json.items():
                if isinstance(v, (int, float)):
                    agg_features[k] = agg_features.get(k, 0.0) + float(v)
            valid_count += 1
        except Exception:
            pass
            
    if valid_count > 0:
        for k in agg_features:
            agg_features[k] /= valid_count

    yield f"[联邦学习] 📈 特征统计: 正常={normal_count} 异常={anomaly_count}"
    
    # 取前两个特征展示以避免输出过长
    display_keys = list(agg_features.keys())[:2]
    if display_keys:
        display_str = " | ".join([f"{k}={agg_features[k]:.2f}" for k in display_keys])
        yield f"[联邦学习] 📈 提取特征向量快照: {display_str}..."
    else:
        yield "[联邦学习] 📈 提取特征向量快照: 空"
        
    await asyncio.sleep(0.8)

    # 步骤3: 生成本地模型哈希
    yield "[联邦学习] 🔐 正在生成本地模型权重哈希 (SHA-256)..."
    await asyncio.sleep(0.5)

    raw_data = f"{time.time()}-{feature_count}-{anomaly_count}-" + "-".join([str(v) for v in agg_features.values()])
    local_model_hash = hashlib.sha256(raw_data.encode()).hexdigest()[:16]

    yield f"[联邦学习] 🔑 Local_Model_Hash: {local_model_hash}"
    await asyncio.sleep(0.4)

    # 步骤4: 模拟上传云端
    yield "[联邦学习] ☁️ 正在上传本地模型权重至云端聚合中心..."
    await asyncio.sleep(1.0)

    yield "[联邦学习] 📤 上传进度: 25% - 序列化模型参数..."
    await asyncio.sleep(0.5)
    yield "[联邦学习] 📤 上传进度: 50% - 建立安全通道 (TLS 1.3)..."
    await asyncio.sleep(0.5)
    yield "[联邦学习] 📤 上传进度: 75% - 传输加密权重参数..."
    await asyncio.sleep(0.5)
    yield "[联邦学习] 📤 上传进度: 100% - 上传完成！"
    await asyncio.sleep(0.6)

    # 步骤5: 云端聚合
    yield "[联邦学习] 🏭 云端联邦聚合中心正在执行 FedAvg 算法..."
    await asyncio.sleep(0.8)

    global_round = max(feature_count // 10, 1)
    global_version = f"Global_V{global_round}.0"

    yield f"[联邦学习] 🧮 正在聚合 {global_round} 个边缘节点的模型权重..."
    await asyncio.sleep(1.0)

    yield f"[联邦学习] ✅ 联邦聚合完成！生成新全局模型: {global_version}"
    await asyncio.sleep(0.4)

    # 步骤6: 下发全局模型
    yield "[联邦学习] ⬇️ 正在下载全局模型至边缘节点..."
    await asyncio.sleep(0.6)

    yield f"[联邦学习] 📥 全局模型 {global_version} 已部署至边缘节点"
    await asyncio.sleep(0.3)

    # 记录到本地数据库
    edge_db.insert_federated_log(local_model_hash, global_version, feature_count)

    yield "[联邦学习] 💾 同步日志已写入边缘数据库"
    yield f"[联邦学习] 🎉 联邦学习同步完成！边缘节点已获得最新全局威胁情报"

    yield {"__result__": {
        "success": True,
        "local_model_hash": local_model_hash,
        "global_model_version": global_version,
        "feature_count": feature_count,
        "anomaly_count": anomaly_count,
        "normal_count": normal_count,
        "sync_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    }}
