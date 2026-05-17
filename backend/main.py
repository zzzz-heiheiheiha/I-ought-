"""
I-ought - IoT 流量智能审查系统
FastAPI 服务主入口
"""

import asyncio
import os
from typing import Optional, List, Dict
from fastapi import FastAPI, Query
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

# ==================== 配置区域 ====================
# 在这里修改您的 API 配置
CONFIG = {
    "OPENAI_API_KEY": "sk-xxxxxxxxxxxxxxxx",  # 替换为您的 DeepSeek API Key
    "OPENAI_BASE_URL": "https://api.deepseek.com/v1",  # API 基础地址
    "MODEL_NAME": "deepseek-chat",  # 模型名称
    "MONITOR_INTERVAL": 10,  # 实时监控间隔（秒）
    "MAX_ALERTS": 100,  # 最大告警数量
}

# 自动设置环境变量（供 agent_core 使用）
os.environ["OPENAI_API_KEY"] = CONFIG["OPENAI_API_KEY"]
os.environ["OPENAI_BASE_URL"] = CONFIG["OPENAI_BASE_URL"]
os.environ["MODEL_NAME"] = CONFIG["MODEL_NAME"]
# ==================== 配置区域结束 ====================

from sniffer import sniffer, get_mock_traffic_batch, SCAPY_AVAILABLE
from agent_core import analyze_traffic


# ==================== 实时监控模块 ====================
class RealtimeMonitor:
    def __init__(self, interval: int = 10):
        self.interval = interval
        self.monitoring_active = False
        self.monitor_task: Optional[asyncio.Task] = None
        self.alerts: List[Dict] = []
        self.last_analyzed_count = 0
        self.max_alerts = CONFIG["MAX_ALERTS"]

    async def _monitor_loop(self):
        while self.monitoring_active:
            try:
                traffic = sniffer.get_captured_traffic(100)
                current_count = len(traffic)

                if current_count > self.last_analyzed_count:
                    new_traffic = traffic[self.last_analyzed_count:]
                    for packet in new_traffic:
                        analysis = await analyze_traffic(packet)
                        if analysis.get("is_anomaly", False):
                            alert = {
                                "id": len(self.alerts) + 1,
                                "traffic": packet,
                                "analysis": analysis,
                                "handled": False,
                                "timestamp": packet.get("timestamp", "")
                            }
                            self.alerts.append(alert)
                            print(f"[ALERT] 检测到异常: {analysis.get('threat_type')} - {packet.get('src_ip')} -> {packet.get('dst_ip')}")
                    
                    if len(self.alerts) > self.max_alerts:
                        self.alerts = self.alerts[-self.max_alerts:]
                    
                    self.last_analyzed_count = current_count

                await asyncio.sleep(self.interval)
            except Exception as e:
                print(f"[ERROR] Monitor loop error: {e}")
                await asyncio.sleep(self.interval)

    def start(self):
        if self.monitoring_active:
            return False
        self.monitoring_active = True
        self.monitor_task = asyncio.create_task(self._monitor_loop())
        print(f"[INFO] Started realtime monitor (interval: {self.interval}s)")
        return True

    def stop(self):
        self.monitoring_active = False
        if self.monitor_task:
            self.monitor_task.cancel()
            self.monitor_task = None
        print("[INFO] Stopped realtime monitor")
        return True

    def get_alerts(self, unhandled_only: bool = False) -> List[Dict]:
        if unhandled_only:
            return [a for a in self.alerts if not a.get("handled", False)]
        return self.alerts.copy()

    def resolve_alert(self, alert_id: int) -> bool:
        for alert in self.alerts:
            if alert.get("id") == alert_id:
                alert["handled"] = True
                return True
        return False

    def get_status(self) -> Dict:
        return {
            "monitoring_active": self.monitoring_active,
            "interval": self.interval,
            "total_alerts": len(self.alerts),
            "unhandled_alerts": len([a for a in self.alerts if not a.get("handled", False)]),
            "last_analyzed_count": self.last_analyzed_count
        }


monitor = RealtimeMonitor(interval=CONFIG["MONITOR_INTERVAL"])


app = FastAPI(title="I-ought - IoT 流量智能审查系统", version="1.0")

app.mount("/frontend", StaticFiles(directory="../frontend"), name="frontend")


@app.get("/")
async def root():
    return FileResponse("../frontend/index.html")


@app.get("/api/traffic/list")
async def list_traffic(count: int = 20):
    if SCAPY_AVAILABLE:
        traffic = sniffer.get_captured_traffic(count)
    else:
        traffic = get_mock_traffic_batch()

    return {
        "using_real_traffic": SCAPY_AVAILABLE,
        "traffic": traffic
    }


@app.get("/api/traffic/analyze_all")
async def analyze_all_traffic(use_mock: bool = False):
    if SCAPY_AVAILABLE and not use_mock:
        traffic_batch = sniffer.get_captured_traffic(20)
        if not traffic_batch:
            traffic_batch = get_mock_traffic_batch()
            using_real = False
        else:
            using_real = True
    else:
        traffic_batch = get_mock_traffic_batch()
        using_real = False

    tasks = [analyze_traffic(packet) for packet in traffic_batch]
    analysis_results = await asyncio.gather(*tasks)

    results = []
    for packet, analysis in zip(traffic_batch, analysis_results):
        results.append({
            "traffic": packet,
            "analysis": analysis
        })

    return {
        "using_real_traffic": using_real,
        "results": results
    }


@app.get("/api/traffic/interfaces")
async def get_interfaces():
    return sniffer.get_interfaces()


@app.post("/api/traffic/start")
async def start_traffic_capture(interface: Optional[str] = Query(None, description="网络接口名称")):
    success = sniffer.start_sniffing(interface)
    return {
        "success": success,
        "message": f"Started traffic capture on {interface if interface else 'all interfaces'}" if success else "Failed to start capture"
    }


@app.post("/api/traffic/stop")
async def stop_traffic_capture():
    sniffer.stop_sniffing()
    return {
        "success": True,
        "message": "Stopped traffic capture"
    }


@app.get("/api/traffic/status")
async def get_traffic_status():
    return sniffer.get_status()


# ==================== 实时监控 API ====================
@app.post("/api/monitor/start")
async def start_monitor():
    success = monitor.start()
    return {
        "success": success,
        "message": "Started realtime monitor" if success else "Monitor already active"
    }


@app.post("/api/monitor/stop")
async def stop_monitor():
    monitor.stop()
    return {
        "success": True,
        "message": "Stopped realtime monitor"
    }


@app.get("/api/monitor/status")
async def get_monitor_status():
    return monitor.get_status()


@app.get("/api/monitor/alerts")
async def get_alerts(unhandled_only: bool = False):
    return {
        "alerts": monitor.get_alerts(unhandled_only)
    }


@app.post("/api/monitor/alerts/{alert_id}/resolve")
async def resolve_alert(alert_id: int):
    success = monitor.resolve_alert(alert_id)
    return {
        "success": success,
        "message": f"Alert {alert_id} resolved" if success else f"Alert {alert_id} not found"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)