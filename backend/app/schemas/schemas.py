from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional

class QueryIPResponse(BaseModel):
    query_ip: str = Field(..., description="查询的IP地址")
    reputation: str = Field(..., description="声誉状态 (malicious, safe, unknown)")
    tags: List[str] = Field(..., description="相关标签")
    risk_level: str = Field(..., description="风险等级 (高危, 中危, 低危, 安全, 未知)")
    query_time: str = Field(..., description="查询时间")

class SIEMWebhookRequest(BaseModel):
    alert_type: str = Field("traffic_anomaly", description="告警类型")
    severity: str = Field("medium", description="严重程度")
    device_type: Optional[str] = Field(None, description="设备类型")
    src_ip: Optional[str] = Field(None, description="源IP")
    dst_ip: Optional[str] = Field(None, description="目标IP")
    threat_type: Optional[str] = Field(None, description="威胁类型")

class SIEMWebhookResponse(BaseModel):
    success: bool = Field(..., description="是否成功接收")
    alert: Dict[str, Any] = Field(..., description="接收到的告警内容")
