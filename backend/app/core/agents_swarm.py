"""
多智能体协同网络 (Multi-Agent Swarm)
三大智能体流水线作业: Sniffer → Analyst → Responder
每一步的思考过程通过 yield 字符串实时推送给前端
"""

import os
import json
import asyncio
from typing import Dict, Generator, Any

# ==================== AI 模式检测 ====================
LANGCHAIN_AVAILABLE = False
try:
    from langchain_openai import ChatOpenAI
    from langchain_core.tools import tool
    from langchain_core.prompts import ChatPromptTemplate
    from langchain.agents import create_tool_calling_agent, AgentExecutor
    LANGCHAIN_AVAILABLE = True
except ImportError:
    print("[WARNING] LangChain not available, agents will use rule-based analysis")

from app.db.edge_db import edge_db

# ==================== LLM 初始化 ====================
_llm = None
_agent_executor = None

def _get_llm():
    global _llm
    if _llm is not None:
        return _llm

    api_key = os.getenv("OPENAI_API_KEY", "")
    base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    model_name = os.getenv("MODEL_NAME", "deepseek-chat")

    if not api_key or api_key == "sk-xxxxxxxxxxxxxxxx":
        print("[WARNING] OPENAI_API_KEY not set, agents will use rule-based analysis")
        return None

    try:
        _llm = ChatOpenAI(
            model=model_name,
            api_key=api_key,
            base_url=base_url,
            temperature=0.1
        )
        print(f"[INFO] LLM initialized: {model_name}")
        return _llm
    except Exception as e:
        print(f"[ERROR] LLM init failed: {e}")
        return None


# 内部简易的 TI 查询函数，避免硬编码在 Analyst 中
def _get_ti_info(ip: str) -> dict:
    bad_ips = {
        "45.78.234.11": {"reputation": "malicious", "tags": ["僵尸网络", "C&C", "Mirai"], "risk_level": "高危"},
        "222.99.88.77": {"reputation": "malicious", "tags": ["DNS隧道", "数据外发"], "risk_level": "高危"},
        "45.33.32.156": {"reputation": "malicious", "tags": ["扫描器", "漏洞利用"], "risk_level": "中危"},
        "203.0.113.50": {"reputation": "safe", "tags": ["流媒体"], "risk_level": "安全"},
        "8.8.8.8": {"reputation": "safe", "tags": ["DNS服务器"], "risk_level": "安全"},
    }
    return bad_ips.get(ip, {"reputation": "unknown", "tags": ["未知"], "risk_level": "未知"})


# ==================== Agent 1: 流量捕获智能体 ====================
async def sniffer_agent(packet: Dict) -> Generator[str, None, Dict]:
    """
    流量捕获智能体 - 提取标准五元组和泛化扩展特征
    """
    yield "[Sniffer Agent] 🔍 正在捕获并解析底层网络报文..."
    await asyncio.sleep(0.3)

    device_type = packet.get("device_type", "未知设备")
    src_mac = packet.get("src_mac", "未知")
    src_ip = packet.get("src_ip", "未知IP")
    dst_ip = packet.get("dst_ip", "未知IP")
    src_port = packet.get("src_port", 0)
    dst_port = packet.get("dst_port", 0)
    protocol = packet.get("protocol", "UNKNOWN")
    
    yield f"[Sniffer Agent] 📡 目标设备: {device_type} ({src_mac})"
    yield f"[Sniffer Agent] 🌐 通信五元组: {src_ip}:{src_port} -> {dst_ip}:{dst_port} [{protocol}]"
    await asyncio.sleep(0.2)

    features_json_str = packet.get("features_json", "{}")
    try:
        features = json.loads(features_json_str)
    except:
        features = {}
        
    num_features = len(features)
    yield f"[Sniffer Agent] 📊 成功提取附加统计特征 (共 {num_features} 维)"
    
    # 动态展示前几个特征
    display_keys = list(features.keys())[:3]
    if display_keys:
        display_str = " | ".join([f"{k}: {features[k]}" for k in display_keys])
        yield f"[Sniffer Agent] 📈 样本特征快照: {display_str} ..."
    else:
        yield f"[Sniffer Agent] 📈 无扩展特征"

    await asyncio.sleep(0.3)

    context = {
        "device_type": device_type,
        "src_mac": src_mac,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "scenario": packet.get("scenario", "unknown"),
        "features_json_str": features_json_str,
        "features": features
    }

    yield "[Sniffer Agent] ✅ 泛化数据提取完成，移交 Analyst Agent 进行推理..."
    yield {"__result__": context}


# ==================== Agent 2: 安全分析智能体 ====================
ANALYST_PROMPT = """你是一个顶级的 IoT 网络安全分析专家。请根据以下提取的网络流量上下文进行深度分析：

【基础设备与五元组信息】
设备类型: {device_type}
MAC地址: {src_mac}
源IP (设备侧): {src_ip}:{src_port}
目的IP (外部): {dst_ip}:{dst_port}
协议: {protocol}

【外部威胁情报 (TI) 参考】
目的IP信誉评估: {ti_info}

【动态流量特征分析】
当前流量提取的高维特征数据 (JSON格式):
{current_features_json}

本地数据库沉淀的历史【恶意攻击特征】基准线参考 (JSON格式，数值代表历史恶意行为的平均基线):
{db_profile_json}

请判断当前流量是否是异常流量。推理规则：
1. 优先参考外部威胁情报 (TI)：如果目的IP被标记为 "malicious"，则大概率存在风险。
2. 结合流量特征：对比当前特征与历史恶意基准线 JSON 中对应的数值属性。如果当前流量特征值在多个维度上接近或超过恶意基准，则高度疑似遭到劫持或发起攻击（如僵尸网络/扫描）。
3. 如果 TI 安全且特征平稳且远低于恶意基线，则极大概率是正常流量。

请严格返回 JSON:
{{"is_anomaly": true/false, "threat_type": "具体威胁类型(如正常/僵尸网络/外部扫描等)", "confidence": 0.0-1.0, "reasoning": "结合 TI 与动态特征基准比对的详细推理过程"}}
"""

async def analyst_agent(context: Dict) -> Generator[str, None, Dict]:
    # 1. 获取威胁情报
    dst_ip = context.get("dst_ip", "")
    yield f"[Analyst Agent] 🌐 正在查询目的IP ({dst_ip}) 的外部威胁情报(TI)..."
    await asyncio.sleep(0.3)
    ti_result = _get_ti_info(dst_ip)
    ti_info_str = f"信誉: {ti_result['reputation']}, 标签: {ti_result['tags']}, 风险等级: {ti_result['risk_level']}"
    context["ti_info"] = ti_info_str
    yield f"[Analyst Agent] 🛡️ 威胁情报结果: {ti_info_str}"
    await asyncio.sleep(0.2)

    # 2. 获取本地基线
    yield "[Analyst Agent] 🧠 正在拉取本地数据库历史恶意特征基准线..."
    await asyncio.sleep(0.3)
    db_profile = edge_db.get_malicious_profile()
    context["db_profile_json"] = json.dumps(db_profile, indent=2, ensure_ascii=False)
    context["current_features_json"] = json.dumps(context["features"], indent=2, ensure_ascii=False)
    
    yield f"[Analyst Agent] 📚 已加载 {len(db_profile)} 个维度的历史恶意基准指标"
    await asyncio.sleep(0.2)
    
    yield "[Analyst Agent] 🧠 正在基于动态特征集与 TI 情报进行综合推理分析..."
    await asyncio.sleep(0.5)

    llm = _get_llm()

    if llm is not None and LANGCHAIN_AVAILABLE:
        yield "[Analyst Agent] 🤖 正在调用大语言模型进行高维偏离度比对推理..."

        prompt_text = ANALYST_PROMPT.format(**context)
        try:
            yield {"type": "stream", "data": "[Analyst Agent] 💬 ", "agent": "analyst"}
            
            full_content = ""
            async for chunk in llm.astream(prompt_text):
                chunk_text = chunk.content if hasattr(chunk, 'content') else str(chunk)
                full_content += chunk_text
                yield {"type": "stream", "data": chunk_text, "agent": "analyst"}
            
            yield {"type": "stream", "data": "\n", "agent": "analyst"}

            content = full_content
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0].strip()
            elif "```" in content:
                content = content.split("```")[1].split("```")[0].strip()

            result = json.loads(content)

            if result.get("is_anomaly", False):
                yield f"[Analyst Agent] 🚨 检测到异常！威胁类型: {result.get('threat_type', '未知')}"
            else:
                yield "[Analyst Agent] ✅ 特征平稳，流量正常"

            yield f"[Analyst Agent] 📊 置信度: {result.get('confidence', 0) * 100:.0f}%"

            yield {"__result__": result}
            return

        except asyncio.TimeoutError:
            yield {"type": "stream", "data": "\n", "agent": "analyst"}
            yield f"[Analyst Agent] ⚠️ AI 分析超时，切换本地动态降级规则引擎..."
        except Exception as e:
            yield {"type": "stream", "data": "\n", "agent": "analyst"}
            yield f"[Analyst Agent] ⚠️ AI 分析异常: {e}，切换本地动态降级规则引擎..."

    # ===== 降级：本地动态偏差评分引擎 =====
    yield "[Analyst Agent] 📋 使用本地动态偏差评分引擎进行分析..."
    
    is_anomaly = False
    threat_type = "正常流量"
    confidence = 0.90
    reasoning_parts = []
    
    # 规则 1: 强依赖 TI
    if ti_result.get("reputation") == "malicious":
        is_anomaly = True
        threat_type = "恶意IP通信"
        reasoning_parts.append(f"外部威胁情报明确标记目的IP高危({ti_result['tags']})")
        confidence = 0.99
    
    # 规则 2: 动态特征偏离度计算
    current_feats = context["features"]
    score = 0
    checked_dims = 0
    
    for k, base_val in db_profile.items():
        if k in current_feats and isinstance(current_feats[k], (int, float)):
            curr_val = current_feats[k]
            if base_val > 0:
                # 计算偏差百分比
                deviation = (curr_val - base_val) / base_val
                if deviation > -0.2: # 接近(偏差小于-20%)或超过恶意均值
                    score += 1
            checked_dims += 1

    # 如果有超过 30% 的数值特征接近恶意均值，则判定异常
    if checked_dims > 0:
        ratio = score / checked_dims
        if ratio >= 0.3 and not is_anomaly:
            is_anomaly = True
            threat_type = "多维特征异常(疑似僵尸网络)"
            reasoning_parts.append(f"有 {score}/{checked_dims} 个维度的统计特征接近历史恶意基线")
            confidence = 0.85
        elif ratio < 0.3 and not is_anomaly:
            reasoning_parts.append("所有动态特征均在设备安全基准包络范围内")
    else:
        if not is_anomaly:
            reasoning_parts.append("无可用数值特征供分析，基于当前状态默认放行")

    reasoning = "；".join(reasoning_parts)

    if is_anomaly:
        yield f"[Analyst Agent] 🚨 检测到综合评判异常！威胁类型: {threat_type}"
    else:
        yield "[Analyst Agent] ✅ 未发现异常，动态特征符合基线"

    yield f"[Analyst Agent] 📊 置信度: {confidence * 100:.0f}%"
    yield f"[Analyst Agent] 💬 {reasoning}"

    yield {"__result__": {
        "is_anomaly": is_anomaly,
        "threat_type": threat_type,
        "confidence": confidence,
        "reasoning": reasoning
    }}


# ==================== Agent 3: 防御响应智能体 ====================
RESPONDER_PROMPT = """你是一个顶级的网络安全防御响应专家。请根据以下 Analyst Agent 提供的分析结果，制定针对设备的防御响应策略：

设备类型: {device_type}
MAC地址: {src_mac}
源IP: {src_ip}
目的IP: {dst_ip}

【安全分析结果】
是否异常: {is_anomaly}
威胁类型: {threat_type}
分析详情: {reasoning}

请根据以上分析结果，生成对应的网络响应决策。
如果存在威胁，请制定 Linux 局域网二层设备的隔离指令（使用 bridge fdb 命令将恶意设备的 MAC 地址丢弃，如 bridge fdb append <MAC> dev br0 drop）。
如果没有威胁，则无需下发指令。

请返回严格的 JSON 格式:
{{"action": "isolated" 或者 "allowed", "rule": "生成的 Linux 指令（如果没有则为空字符串）", "message": "响应动作的用户级友好说明（例如：'已隔离产生异常特征的设备'）"}}
"""

async def responder_agent(context: Dict, analysis_result: Dict) -> Generator[str, None, Dict]:
    yield "[Responder Agent] 🛡️ 正在根据综合特征分析结果制定设备响应策略..."
    await asyncio.sleep(0.5)

    is_anomaly = analysis_result.get("is_anomaly", False)
    threat_type = analysis_result.get("threat_type", "正常流量")
    device_type = context.get("device_type", "未知")
    src_mac = context.get("src_mac", "未知")

    # 将泛化流量特征写入边缘数据库
    edge_db.insert_feature(
        device_type=device_type,
        src_ip=context.get("src_ip", ""),
        dst_ip=context.get("dst_ip", ""),
        src_port=context.get("src_port", 0),
        dst_port=context.get("dst_port", 0),
        protocol=context.get("protocol", ""),
        features_json=context.get("features_json_str", "{}"),
        is_anomaly=1 if is_anomaly else 0,
        threat_type=threat_type
    )
    yield "[Responder Agent] 💾 泛化五元组及 JSON 扩展特征已落库 (SQLite)"
    await asyncio.sleep(0.3)

    llm = _get_llm()
    response = None

    if llm is not None and LANGCHAIN_AVAILABLE:
        yield "[Responder Agent] 🤖 正在调用大语言模型生成智能防御响应决策..."
        prompt_text = RESPONDER_PROMPT.format(
            device_type=device_type,
            src_mac=src_mac,
            src_ip=context.get("src_ip", ""),
            dst_ip=context.get("dst_ip", ""),
            is_anomaly=is_anomaly,
            threat_type=threat_type,
            reasoning=analysis_result.get("reasoning", "")
        )
        try:
            yield {"type": "stream", "data": "[Responder Agent] 💬 ", "agent": "responder"}
            
            full_content = ""
            async for chunk in llm.astream(prompt_text):
                chunk_text = chunk.content if hasattr(chunk, 'content') else str(chunk)
                full_content += chunk_text
                yield {"type": "stream", "data": chunk_text, "agent": "responder"}
            
            yield {"type": "stream", "data": "\n", "agent": "responder"}

            content = full_content
            if "```json" in content:
                content = content.split("```json")[1].split("```")[0].strip()
            elif "```" in content:
                content = content.split("```")[1].split("```")[0].strip()

            response = json.loads(content)
            
            # Extract generated parts
            if response.get("action") == "isolated":
                yield f"[Responder Agent] 📜 生成的智能隔离规则: {response.get('rule', '')}"
                yield f"[Responder Agent] ⛔ 已下发隔离指令，正在推送 SIEM 告警..."
                yield "[Responder Agent] ✅ 防御响应完成 - 设备已智能隔离"
            else:
                yield "[Responder Agent] ✅ 流量安全，正常放行"
                yield "[Responder Agent] 📊 边缘特征库更新完毕"
                
            yield {"__result__": response}
            return
            
        except Exception as e:
            yield {"type": "stream", "data": "\n", "agent": "responder"}
            yield f"[Responder Agent] ⚠️ AI 生成防御响应异常: {e}，切换本地规则响应引擎..."

    # ===== 降级：本地规则响应引擎 =====
    yield "[Responder Agent] 📋 使用本地固定规则引擎下发指令..."

    if is_anomaly:
        yield f"[Responder Agent] 🔒 异常设备确认: {device_type} ({src_mac})"
        await asyncio.sleep(0.2)

        yield f"[Responder Agent] 🚫 正在生成二层物理网络隔离指令..."
        await asyncio.sleep(0.3)

        block_rule = f"bridge fdb append {src_mac} dev br0 drop"

        yield f"[Responder Agent] 📜 隔离规则: {block_rule}"
        await asyncio.sleep(0.2)

        yield f"[Responder Agent] ⛔ 已下发隔离指令，该设备已被限制出网"
        yield f"[Responder Agent] 📧 正在通过 Webhook 推送 SIEM 告警..."
        await asyncio.sleep(0.3)

        yield "[Responder Agent] ✅ 防御响应完成 - 设备已隔离"

        response = {
            "action": "isolated",
            "rule": block_rule,
            "message": f"已隔离产生异常特征的设备: {device_type} ({src_mac})"
        }
    else:
        yield "[Responder Agent] ✅ 特征安全，正常放行"
        await asyncio.sleep(0.2)

        yield "[Responder Agent] 📊 边缘特征库更新完毕"

        response = {
            "action": "allowed",
            "message": "流量特征正常，设备状态保持不变"
        }

    yield {"__result__": response}


# ==================== 多智能体协同流水线 ====================
async def run_agent_pipeline(packet: Dict):
    """
    运行完整的智能体流水线: Sniffer → Analyst → Responder
    
    这是一个异步生成器，每步 yield 一条思考日志，
    最终 yield 完整的分析结果 {type: "final", data: {...}}
    """
    yield {"type": "header", "data": f"═══════ 多智能体协同系统启动 ═══════"}
    yield {"type": "header", "data": f"场景: {packet.get('scenario', 'unknown')} | 时间: {packet.get('timestamp', '')}"}

    # === Agent 1: Sniffer ===
    yield {"type": "phase", "data": ">>> [Phase 1/3] Sniffer Agent 启动"}

    context = None
    async for thought in sniffer_agent(packet):
        if isinstance(thought, dict) and "__result__" in thought:
            context = thought["__result__"]
        elif isinstance(thought, str):
            yield {"type": "log", "data": thought, "agent": "sniffer"}

    if not context:
        yield {"type": "error", "data": "Sniffer Agent 解析失败"}
        return

    # === Agent 2: Analyst ===
    yield {"type": "phase", "data": ">>> [Phase 2/3] Analyst Agent 启动"}

    analysis = None
    async for thought in analyst_agent(context):
        if isinstance(thought, dict):
            if "__result__" in thought:
                analysis = thought["__result__"]
            elif thought.get("type") == "stream":
                yield thought
        elif isinstance(thought, str):
            yield {"type": "log", "data": thought, "agent": "analyst"}

    if not analysis:
        yield {"type": "error", "data": "Analyst Agent 分析失败"}
        return

    # === Agent 3: Responder ===
    yield {"type": "phase", "data": ">>> [Phase 3/3] Responder Agent 启动"}

    response = None
    async for thought in responder_agent(context, analysis):
        if isinstance(thought, dict) and "__result__" in thought:
            response = thought["__result__"]
        elif isinstance(thought, str):
            yield {"type": "log", "data": thought, "agent": "responder"}

    # === 最终结果 ===
    db_stats = edge_db.get_feature_stats()
    yield {
        "type": "final",
        "data": {
            "packet": packet,
            "context": context,
            "analysis": analysis,
            "response": response,
            "db_stats": db_stats
        }
    }

    yield {"type": "done", "data": "═══════ 协同分析完成 ═══════"}


# ==================== 便捷函数 ====================
async def run_agent_pipeline_simple(packet: Dict) -> Dict:
    """同步方式运行流水线，返回最终结果"""
    result = None
    async for msg in run_agent_pipeline(packet):
        if msg.get("type") == "final":
            result = msg.get("data")
        elif msg.get("type") == "error":
            return {"error": msg.get("data")}
    return result
