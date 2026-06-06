"""
I-ought v2 - 基于边缘联邦与多智能体协同的 IoT 动态防御系统
FastAPI 服务主入口 + WebSocket + REST API
"""

import asyncio
import os
import json
from typing import Optional
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
import sys

# Get root directory for absolute paths
if getattr(sys, 'frozen', False):
    # Running as compiled executable
    BASE_DIR = os.path.dirname(sys.executable)
    # The inner modules might need the sys.path as well depending on bundling, but PyInstaller handles that.
else:
    # Running as script
    # main.py is in backend/app/, so root is 3 levels up
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    # Add backend dir to sys.path
    sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

# ==================== 配置区域 ====================
CONFIG = {
    "OPENAI_API_KEY": "sk-27d5067b35f54d769856a3c6957f22e0",  # 替换为您的 DeepSeek API Key
    "OPENAI_BASE_URL": "https://api.deepseek.com/v1",
    "MODEL_NAME": "deepseek-v4-flash",
}

os.environ["OPENAI_API_KEY"] = CONFIG["OPENAI_API_KEY"]
os.environ["OPENAI_BASE_URL"] = CONFIG["OPENAI_BASE_URL"]
os.environ["MODEL_NAME"] = CONFIG["MODEL_NAME"]
# ==================== 配置区域结束 ====================

from app.api.endpoints import router as api_router
from app.api.offline import router as offline_router
from app.services.mock_traffic import get_scenario_traffic, get_all_scenario_names
from app.core.agents_swarm import run_agent_pipeline, run_agent_pipeline_simple
from app.services.federated import simulate_federated_sync
from app.db.edge_db import edge_db

app = FastAPI(title="I-ought v2 - 多智能体协同防御系统", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/frontend", StaticFiles(directory=FRONTEND_DIR), name="frontend")


app.include_router(api_router)
app.include_router(offline_router)

@app.get("/")
async def root():
    return FileResponse(os.path.join(FRONTEND_DIR, "index.html"))

from app.db.edge_db import edge_db
from app.core.data_loader import DATA_CACHE, get_random_record

# ==================== WebSocket: 实时多智能体协同分析 ====================
@app.websocket("/ws/analyze")
async def websocket_analyze(websocket: WebSocket):
    """
    WebSocket 接口 - 前端注入流量场景，后端实时返回多智能体分析过程
    支持指令: JSON 格式 {"action": "..."}
    """
    await websocket.accept()
    print("[WS] 前端已连接")
    
    ingest_task = None
    stop_ingest_event = asyncio.Event()
    send_lock = asyncio.Lock()
    
    async def send_msg(msg):
        async with send_lock:
            await websocket.send_text(json.dumps(msg, ensure_ascii=False))

    async def run_pipeline_for_packet(packet, is_real=False):
        await send_msg({
            "type": "scenario",
            "data": "real_sniff" if is_real else packet.get("scenario", "custom")
        })
        async for msg in run_agent_pipeline(packet):
            await send_msg(msg)
            await asyncio.sleep(0.05)

    try:
        while True:
            data_raw = await websocket.receive_text()
            print(f"[WS] 收到指令: {data_raw}")
            
            try:
                data = json.loads(data_raw)
            except:
                data = {"action": "scenario", "scenario": data_raw.strip()}

            action = data.get("action")
            
            if action == "scenario":
                scenario = data.get("scenario", "normal")
                if scenario not in get_all_scenario_names():
                    scenario = "normal"
                packet = get_scenario_traffic(scenario)
                await run_pipeline_for_packet(packet)
                
            elif action == "custom":
                features = data.get("features", {})
                packet = {
                    "device_type": features.get("device_type", "自定义注入设备"),
                    "src_mac": features.get("src_mac", "00:00:00:00:00:00"),
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
                    "scenario": "custom",
                    "features": features
                }
                await run_pipeline_for_packet(packet)

    except WebSocketDisconnect:
        print("[WS] 前端已断开连接")
        stop_ingest_event.set()
    except Exception as e:
        print(f"[WS] 错误: {e}")
        try:
            async with send_lock:
                await websocket.send_text(json.dumps({"type": "error", "data": str(e)}, ensure_ascii=False))
        except:
            pass


# API endpoints moved to routers/api.py


if __name__ == "__main__":
    import uvicorn
    print("=" * 60)
    print("  I-ought v2 - 多智能体协同 IoT 防御系统")
    print("  前端: http://localhost:8000")
    print("  WebSocket: ws://localhost:8000/ws/analyze")
    print("=" * 60)
    uvicorn.run(app, host="0.0.0.0", port=8000)
