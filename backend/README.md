# I-ought Backend - 多智能体协同 IoT 防御系统 (双模架构 v2.0)

![Python Version](https://img.shields.io/badge/Python-3.9%2B-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-00a393.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)

**I-ought** 是一个专为物联网 (IoT) 场景设计的新一代动态防御系统。它将 **多智能体协同 (Multi-Agent Swarm)** 技术与 **大语言模型 (LLM)** 结合，采用了先进的**双模架构**，实现了从网络特征学习演进到实时动态威胁拦截的自动化闭环防御。

系统模拟部署在家庭或企业物联网边缘网关（如智能路由器）上，能够实时守护局域网内的智能电视、扫地机器人、智能摄像头等 IoT 设备。

---

## ✨ 核心双模架构 (Dual-Module Architecture)

### 模块一：学习进化与联邦同步中心 (Offline & Learning Phase)
**无状态的泛化能力库**
- **泛化数据集接入**: 支持吸收任意符合五元组与 JSON 扩展格式的网络数据包，提取高维特征，彻底解除了与单一测试数据集（如 N-BaIoT）的耦合。
- **本地动态画像 (Edge DB)**: 将提取出的数值特征沉淀为标准化的本地 SQLite 基准特征库。
- **联邦学习进化**: 动态提取本地 `features_json` 特征，执行联邦降维哈希与云边聚合同步，使边缘网关获取全局最新能力。
- **离线离群测试**: 提供了专门的 `/api/offline/ingest` 接口，用于纯净的后台样本灌入与准确率评估。

### 模块二：实时威胁检测引擎 (Online & Inference Phase)
**基于多智能体的实战防线**
- **Sniffer Agent (流量嗅探者)**: 负责从底层捕获数据包，实时解析通用五元组及动态附加的高维特征。
- **Analyst Agent (安全分析师)**:
  - **云端大模型模式**: 结合外部威胁情报 (TI) 标签与当前特征偏离度，交由大语言模型执行综合推理。
  - **本地动态降级引擎**: 断网或 LLM 超时时，自动基于当前报文与历史基线特征的相对百分比偏差（如偏离度 > 30%）进行无状态评分和拦截。
- **Responder Agent (防御执行者)**: 根据判定结果下发 Linux 二层物理隔离指令（`bridge fdb drop`），并将新流量数据落盘至 SQLite 实现闭环自进化。

---

## 🚀 快速开始 (Quick Start)

### 1. 环境准备
请确保您的操作系统中已安装 **Python 3.9** 或以上版本。

### 2. 获取代码与安装依赖
克隆项目后，进入 `backend` 目录，并安装依赖包：
```bash
cd backend
pip install -r requirements.txt
```

### 3. 配置大模型 API Key
打开 `app/main.py` 文件，找到 `CONFIG` 配置块，填入您的大模型 API Key。系统默认配置为 DeepSeek：
```python
# app/main.py
CONFIG = {
    "OPENAI_API_KEY": "sk-您的-API-KEY",
    "OPENAI_BASE_URL": "https://api.deepseek.com/v1",
    "MODEL_NAME": "deepseek-chat",
}
```

### 4. 启动后端服务

您可以通过以下两种方式启动系统：

**方式一：通过 Python 脚本运行（适合开发调试）**
在 `backend` 目录下执行启动命令：
```bash
python app/main.py
```

**方式二：通过打包的 `.exe` 一键运行（适合演示和最终用户）**
系统配置了 PyInstaller 打包脚本 `iought-server.spec`。
1. 在 `backend` 目录执行 `pyinstaller iought-server.spec` (或直接运行我们提供的 `iought-server.exe`)。
2. 将生成的 `.exe` 放置在项目根目录（与 `frontend` 文件夹同级）。
3. 直接双击运行，无需配置 Python 环境！

> 服务启动后，请在浏览器中访问 [http://localhost:8000](http://localhost:8000) 体验系统界面。

---

## 📂 目录结构

```text
app/
├── main.py             # FastAPI 主入口 (WebSocket及配置)
├── api/
│   ├── endpoints.py    # REST API 路由 (联邦学习、状态同步等接口)
│   └── offline.py      # 离线学习与批量特征入库 API (模块一)
├── core/
│   ├── agents_swarm.py # 模块二核心：多智能体协同流水线 (无状态泛化版)
│   └── data_loader.py  # 泛化数据集加载与特征适配器
├── db/
│   └── edge_db.py      # SQLite 数据库管理 (支持动态 features_json 存储)
├── schemas/
│   └── schemas.py      # Pydantic 数据验证模型
└── services/
    ├── federated.py    # 联邦学习云边动态特征聚合模拟
    └── mock_traffic.py # 泛化流量生成器
```

---

## 🔌 API 接口与通信协议

### 1. 实时分析流 (WebSocket)
本系统实时引擎入口，采用 WebSocket 实现多智能体思考过程的实时全双工推送。
- **URL**: `ws://localhost:8000/ws/analyze`
- **接收指令**: 支持场景注入或自定义泛化流量注入 `{"action": "custom", "features": {...}}`

### 2. RESTful API 接口
| 请求方式 | 接口路径 | 描述 |
| :--- | :--- | :--- |
| `POST` | `/api/offline/ingest` | 触发离线数据集入库任务，用于模块一的基线库构建 |
| `GET` | `/api/system/status` | 获取系统健康状态、大模型可用性及核心组件状态 |
| `GET` | `/api/federated/sync/stream` | 通过 SSE (Server-Sent Events) 获取联邦学习同步流 |
| `GET` | `/api/db/stats` | 获取 SQLite 边缘数据库中特征落盘的统计信息 |
| `GET` | `/api/db/threats` | 获取近期记录的威胁告警历史列表 |
| `GET` | `/api/devices` | 获取当前受监控的智能物联网设备列表 |
| `POST` | `/api/webhook/siem` | 模拟向企业级 SIEM 系统推送安全告警 |

---
*Developed for Advanced IoT Security Research & Demonstration.*
