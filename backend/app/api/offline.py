"""
离线学习与测试 API
此模块专用于处理批量特征入库、准确率评估等离线操作。
"""

from fastapi import APIRouter, BackgroundTasks
import asyncio
import random
from app.db.edge_db import edge_db
from app.services.mock_traffic import get_scenario_traffic, get_all_scenario_names

router = APIRouter()

# 模拟离线入库任务
async def run_offline_ingest(task_id: str, sample_size: int):
    print(f"[Offline] 开始执行批量特征入库任务: {task_id}, 样本数: {sample_size}")
    scenarios = get_all_scenario_names()
    count = 0
    
    for _ in range(sample_size):
        scenario = random.choice(scenarios)
        packet = get_scenario_traffic(scenario)
        is_anomaly = 0 if scenario == "normal" else 1
        
        edge_db.insert_feature(
            device_type=packet.get("device_type", "未知设备"),
            src_ip=packet.get("src_ip", ""),
            dst_ip=packet.get("dst_ip", ""),
            src_port=packet.get("src_port", 0),
            dst_port=packet.get("dst_port", 0),
            protocol=packet.get("protocol", ""),
            features_json=packet.get("features_json", "{}"),
            is_anomaly=is_anomaly,
            threat_type=scenario
        )
        count += 1
        await asyncio.sleep(0.01) # 避免阻塞主线程太久
        
    print(f"[Offline] 任务完成: {task_id}, 共入库 {count} 条样本。")

@router.post("/api/offline/ingest")
async def trigger_offline_ingestion(background_tasks: BackgroundTasks, sample_size: int = 50):
    """
    触发离线数据集入库任务。
    将指定的样本数量抽取并注入本地 SQLite 特征库中。
    """
    task_id = f"ingest-{random.randint(1000, 9999)}"
    background_tasks.add_task(run_offline_ingest, task_id, sample_size)
    return {"status": "accepted", "task_id": task_id, "message": f"离线入库任务已提交，将在后台抽取 {sample_size} 条记录。"}
