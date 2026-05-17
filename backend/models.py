from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any


class TrafficPacket(BaseModel):
    device_type: str = Field(description="设备类型")
    src_mac: str = Field(description="源MAC地址")
    src_ip: str = Field(description="源IP地址")
    dst_ip: str = Field(description="目标IP地址")
    dst_port: int = Field(description="目标端口")
    protocol: str = Field(description="协议类型 TCP/UDP")
    size: int = Field(description="数据包大小(字节)")
    timestamp: str = Field(default="", description="时间戳")


class AnalysisResult(BaseModel):
    is_anomaly: bool = Field(description="是否异常")
    confidence: float = Field(description="置信度 0.0-1.0")
    threat_type: str = Field(description="威胁类型")
    reasoning: str = Field(description="AI推理过程")


class TrafficWithAnalysis(BaseModel):
    traffic: TrafficPacket
    analysis: AnalysisResult


class CaptureStatus(BaseModel):
    capture_active: bool
    captured_count: int
    scapy_available: bool


class InterfaceInfo(BaseModel):
    name: str
    address: str


class InterfacesResponse(BaseModel):
    available: bool
    interfaces: List[InterfaceInfo]
    error: Optional[str] = None


class StartCaptureResponse(BaseModel):
    success: bool
    message: str


class TrafficListResponse(BaseModel):
    using_real_traffic: bool
    traffic: List[Dict[str, Any]]


class AnalyzeAllResponse(BaseModel):
    using_real_traffic: bool
    results: List[Dict[str, Any]]