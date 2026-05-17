import os
import json
from typing import Dict, Optional

LANGCHAIN_AVAILABLE = False
try:
    from langchain_openai import ChatOpenAI
    from langchain_core.tools import tool
    from langchain_core.prompts import ChatPromptTemplate
    from langchain.agents import create_tool_calling_agent, AgentExecutor
    LANGCHAIN_AVAILABLE = True
except ImportError:
    print("[WARNING] LangChain not available, using mock analysis mode")


class MockAnalysisResult:
    def __init__(self, is_anomaly: bool, confidence: float, threat_type: str, reasoning: str):
        self.is_anomaly = is_anomaly
        self.confidence = confidence
        self.threat_type = threat_type
        self.reasoning = reasoning

    def to_dict(self) -> Dict:
        return {
            "is_anomaly": self.is_anomaly,
            "confidence": self.confidence,
            "threat_type": self.threat_type,
            "reasoning": self.reasoning
        }


@tool
def check_ip_reputation(ip: str) -> str:
    """查询 IP 信誉度

    Args:
        ip: 要查询的 IP 地址

    Returns:
        IP 信誉评估结果
    """
    if ip.startswith("222.") or ip.startswith("45."):
        return "高危恶意IP，曾有僵尸网络活动"
    elif ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
        return "内网IP，正常的本地通信"
    elif ip.startswith("8.8."):
        return "Google DNS 服务器，安全"
    elif ip == "203.0.113.50":
        return "已知的流媒体服务器，安全"
    else:
        return "安全IP，无已知恶意活动"


@tool
def get_device_profile(device_type: str) -> str:
    """查询设备行为画像

    Args:
        device_type: 设备类型

    Returns:
        设备的常规行为描述
    """
    profiles = {
        "智能电视": "通常只访问 80/443 端口的流媒体服务器，不应有非标准高端口出站流量",
        "扫地机器人": "通常只与厂商服务器通信，端口一般为 443 或 8080，流量较小",
        "智能摄像头": "通常使用 80/443/554 端口进行视频流传输，流量较大但目标IP固定",
        "智能音箱": "通常访问厂商API服务器，使用 443 端口，流量较小且频繁",
        "智能空调": "通常只与厂商服务器通信，使用 443 端口，流量很小",
        "智能门锁": "通常只与厂商服务器通信，使用 443 端口，流量极小",
        "未知设备": "行为模式未知，需要进一步分析"
    }
    return profiles.get(device_type, "未知设备类型")


SYSTEM_PROMPT = """你是一个顶级的物联网(IoT)网络安全分析专家。你的任务是分析家庭局域网设备产生的网络流量。

你可以使用工具来查询 IP 信誉和设备常规行为画像。请结合设备的用途、流量特征（端口、大小）以及工具返回的信息，进行深度推理。

即使某些 IP 是安全的，如果它的端口或行为与设备画像不符，也应视为异常。

请严格按照 JSON 格式输出你的分析结论和推理过程(reasoning)。

输出格式示例：
{
    "is_anomaly": true/false,
    "confidence": 0.0-1.0,
    "threat_type": "威胁类型",
    "reasoning": "详细的推理过程"
}
"""

agent_executor = None
llm = None


def _init_llm():
    global llm, agent_executor
    if llm is not None:
        return

    api_key = os.getenv("OPENAI_API_KEY", "")
    base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    model_name = os.getenv("MODEL_NAME", "deepseek-chat")

    if not api_key or api_key == "sk-xxxxxxxxxxxxxxxx":
        print("[WARNING] OPENAI_API_KEY not set, using mock analysis")
        return

    llm = ChatOpenAI(
        model=model_name,
        api_key=api_key,
        base_url=base_url,
        temperature=0.1
    )

    tools = [check_ip_reputation, get_device_profile]
    prompt = ChatPromptTemplate.from_messages([
        ("system", SYSTEM_PROMPT),
        ("user", "{input}"),
    ])
    agent = create_tool_calling_agent(llm, tools, prompt)
    agent_executor = AgentExecutor(agent=agent, tools=tools, verbose=True)


def _mock_analyze(packet: Dict) -> Dict:
    dst_ip = packet.get("dst_ip", "")
    dst_port = packet.get("dst_port", 0)
    size = packet.get("size", 0)
    device_type = packet.get("device_type", "未知设备")

    ip_rep = check_ip_reputation.invoke(dst_ip)
    device_prof = get_device_profile.invoke(device_type)

    is_anomaly = False
    threat_type = "正常流量"
    confidence = 0.95
    reasoning = f"根据IP信誉查询结果：{ip_rep}。根据设备画像：{device_prof}。"

    if "高危" in ip_rep:
        is_anomaly = True
        threat_type = "C&C通信"
        confidence = 0.98
        reasoning += f"目标IP {dst_ip} 被标记为高危恶意地址，这可能是僵尸网络控制通信。"
    elif dst_port > 1000 and dst_port not in [80, 443, 8080, 8443, 53]:
        is_anomaly = True
        threat_type = "异常端口访问"
        confidence = 0.85
        reasoning += f"设备访问了非标准端口 {dst_port}，这与正常的设备行为不符。"
    elif size > 10240:
        is_anomaly = True
        threat_type = "数据外发"
        confidence = 0.80
        reasoning += f"该流量大小为 {size} 字节，明显超出正常设备通信规模。"

    if not is_anomaly:
        threat_type = "正常流量"
        reasoning += "综合判断：流量行为符合设备正常模式，未发现异常。"

    return {
        "is_anomaly": is_anomaly,
        "confidence": confidence,
        "threat_type": threat_type,
        "reasoning": reasoning
    }


def _real_analyze(packet: Dict) -> Dict:
    global agent_executor

    if agent_executor is None:
        _init_llm()
        if agent_executor is None:
            return _mock_analyze(packet)

    context = f"""设备类型：{packet.get('device_type', '未知设备')}
源MAC：{packet.get('src_mac', '未知')}
源IP：{packet.get('src_ip', '未知')}
目标IP：{packet.get('dst_ip', '未知')}
目标端口：{packet.get('dst_port', '未知')}
协议：{packet.get('protocol', '未知')}
流量大小：{packet.get('size', 0)} 字节"""

    try:
        result = agent_executor.invoke({"input": context})
        output = result.get("output", "")

        if "```json" in output:
            start = output.find("```json") + 7
            end = output.find("```", start)
            json_str = output[start:end].strip()
        else:
            json_str = output

        parsed = json.loads(json_str)
        return {
            "is_anomaly": parsed.get("is_anomaly", False),
            "confidence": float(parsed.get("confidence", 0.5)),
            "threat_type": parsed.get("threat_type", "未知"),
            "reasoning": parsed.get("reasoning", "")
        }
    except Exception as e:
        print(f"[ERROR] Agent analysis failed: {e}, falling back to mock")
        return _mock_analyze(packet)


async def analyze_traffic(packet: Dict) -> Dict:
    if LANGCHAIN_AVAILABLE:
        return _real_analyze(packet)
    else:
        return _mock_analyze(packet)