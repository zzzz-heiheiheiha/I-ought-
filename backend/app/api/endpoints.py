import time
import json
from fastapi import APIRouter, Query, Body
from fastapi.responses import StreamingResponse
from app.schemas.schemas import QueryIPResponse, SIEMWebhookRequest, SIEMWebhookResponse
from app.db.edge_db import edge_db
from app.services.federated import simulate_federated_sync

router = APIRouter()

# ==================== REST API: 联邦学习同步 (SSE 流式) ====================
@router.get("/api/federated/sync/stream")
async def federated_sync_stream():
    """
    联邦学习同步接口 - 模拟边缘节点与云端聚合 (SSE)
    前端使用 EventSource 接收
    """
    async def event_generator():
        async for thought in simulate_federated_sync():
            if isinstance(thought, dict) and "__result__" in thought:
                yield f"data: {json.dumps({'type': 'result', 'content': thought['__result__']}, ensure_ascii=False)}\n\n"
            elif isinstance(thought, str):
                yield f"data: {json.dumps({'type': 'log', 'content': thought}, ensure_ascii=False)}\n\n"
    
    return StreamingResponse(event_generator(), media_type="text/event-stream")


# ==================== REST API: 威胁情报查询 ====================
@router.get("/api/ti/query_ip", response_model=QueryIPResponse)
async def query_ip_reputation(ip: str = Query(..., description="要查询的IP地址")):
    """
    威胁情报查询接口 - 模拟外部威胁情报平台
    """
    bad_ips = {
        "45.78.234.11": {"reputation": "malicious", "tags": ["僵尸网络", "C&C", "Mirai"], "risk_level": "高危"},
        "222.99.88.77": {"reputation": "malicious", "tags": ["DNS隧道", "数据外发"], "risk_level": "高危"},
        "45.33.32.156": {"reputation": "malicious", "tags": ["扫描器", "漏洞利用"], "risk_level": "中危"},
        "203.0.113.50": {"reputation": "safe", "tags": ["流媒体"], "risk_level": "安全"},
        "8.8.8.8": {"reputation": "safe", "tags": ["DNS服务器"], "risk_level": "安全"},
    }

    result = bad_ips.get(ip, {
        "reputation": "unknown",
        "tags": ["未知"],
        "risk_level": "未知"
    })

    return QueryIPResponse(
        query_ip=ip,
        **result,
        query_time=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    )


# ==================== REST API: SIEM Webhook 告警外发 ====================
@router.post("/api/webhook/siem", response_model=SIEMWebhookResponse)
async def siem_webhook(data: SIEMWebhookRequest = Body(...)):
    """
    SIEM 告警外发接口 - 模拟企业级 SIEM 平台对接
    """
    alert = {
        "alert_id": f"ALERT-{time.strftime('%Y%m%d%H%M%S', time.localtime())}",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        "source": "I-ought v2 Multi-Agent System",
        "alert_type": data.alert_type,
        "severity": data.severity,
        "details": data.model_dump(),
        "status": "sent"
    }
    print(f"[SIEM Webhook] 告警已外发: {alert['alert_id']}")
    return SIEMWebhookResponse(success=True, alert=alert)


# ==================== REST API: 设备与系统状态 ====================
@router.get("/api/devices")
async def get_devices():
    """获取所有IoT设备信息"""
    from app.services.mock_traffic import DEVICES
    return {"devices": list(DEVICES.values())}


@router.get("/api/db/stats")
async def get_db_stats():
    """获取边缘数据库统计信息"""
    return edge_db.get_feature_stats()


@router.get("/api/db/threats")
async def get_recent_threats(limit: int = 10):
    """获取最近的威胁记录"""
    return {"threats": edge_db.get_recent_threats(limit)}


@router.get("/api/db/features")
async def get_features(limit: int = 50):
    """获取所有流量特征"""
    return {"features": edge_db.get_all_features(limit)}


@router.get("/api/system/status")
async def get_system_status():
    """获取系统状态"""
    from app.core.agents_swarm import LANGCHAIN_AVAILABLE
    from app.services.mock_traffic import get_all_scenario_names
    return {
        "system": "I-ought v2 Multi-Agent Defense System",
        "version": "2.0",
        "agents": {
            "sniffer_agent": "online",
            "analyst_agent": "online",
            "responder_agent": "online"
        },
        "ai_mode": "LLM" if LANGCHAIN_AVAILABLE else "rule_engine",
        "edge_db": edge_db.get_feature_stats(),
        "scenarios": get_all_scenario_names()
    }
