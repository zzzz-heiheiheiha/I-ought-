# I-ought - IoT 流量智能审查系统

基于 AI 的物联网(IoT)网络流量智能分析与异常检测系统。

## 系统架构

```
┌─────────────────────────────────────────────────────────────┐
│                    前端界面 (HTML + JS)                      │
├─────────────────────────────────────────────────────────────┤
│                    FastAPI 后端服务                          │
├─────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   sniffer.py │  │ agent_core.py│  │   models.py  │      │
│  │ 网络流量捕获  │  │  AI分析智能体 │  │  数据模型    │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
└─────────────────────────────────────────────────────────────┘
```

## 技术栈

| 模块 | 技术 | 版本 | 用途 |
|------|------|------|------|
| 后端框架 | FastAPI | 0.104.1 | API 服务与路由 |
| 服务器 | Uvicorn | 0.24.0 | ASGI 服务器 |
| AI 框架 | LangChain | 0.1.10 | 智能体构建与工具调用 |
| LLM 接口 | langchain-openai | 0.1.4 | OpenAI/DeepSeek API |
| 网络抓包 | Scapy | latest | 实时网络流量捕获 |
| 数据验证 | Pydantic | 2.5.2 | 数据模型定义 |
| 前端框架 | TailwindCSS | 3.x | 样式框架 (CDN) |
| 图标库 | FontAwesome | 6.x | 图标资源 (CDN) |

## 核心功能

### 1. 实时网络流量捕获
- 使用 Scapy 库捕获真实网络数据包
- 支持选择特定网络接口
- 自动识别设备类型（基于 MAC 地址前缀）

### 2. AI 智能分析
- 基于 LangChain 构建的安全分析智能体
- **IP 信誉查询工具**：检测高危恶意 IP 地址
- **设备行为画像工具**：根据设备类型判断行为是否异常
- 支持真实 AI (DeepSeek/OpenAI) 和模拟分析两种模式

### 3. 实时监控告警
- 自动定期分析新捕获的流量
- 检测到异常自动生成告警
- 支持告警标记已处理

### 4. Web 可视化界面
- 深色科技感主题设计
- 实时显示捕获状态和告警
- 详细的流量分析结果展示

## 项目结构

```
I-ought/
├── backend/
│   ├── main.py          # FastAPI 服务主入口
│   ├── sniffer.py       # 网络流量捕获模块
│   ├── agent_core.py    # AI 分析智能体模块
│   ├── models.py        # 数据模型定义
│   └── requirements.txt # 依赖配置
└── frontend/
    └── index.html       # 前端界面
```

## 快速开始

### 1. 安装依赖

```bash
cd backend
pip install --prefer-binary -r requirements.txt
```

### 2. 配置 API Key

编辑 `backend/main.py`，配置您的 AI 服务：

```python
CONFIG = {
    "OPENAI_API_KEY": "sk-your-api-key",
    "OPENAI_BASE_URL": "https://api.deepseek.com/v1",
    "MODEL_NAME": "deepseek-chat",
    "MONITOR_INTERVAL": 10,  # 监控间隔（秒）
    "MAX_ALERTS": 100,       # 最大告警数量
}
```

### 3. 启动服务

```bash
python main.py
```

### 4. 访问界面

打开浏览器访问：`http://localhost:8000`

## API 端点

### 流量捕获
| 方法 | 端点 | 说明 |
|------|------|------|
| GET | `/api/traffic/interfaces` | 获取可用网络接口 |
| POST | `/api/traffic/start` | 开始流量捕获 |
| POST | `/api/traffic/stop` | 停止流量捕获 |
| GET | `/api/traffic/status` | 获取捕获状态 |
| GET | `/api/traffic/list` | 获取已捕获的流量 |

### AI 分析
| 方法 | 端点 | 说明 |
|------|------|------|
| GET | `/api/traffic/analyze_all` | 分析所有已捕获流量 |

### 实时监控
| 方法 | 端点 | 说明 |
|------|------|------|
| POST | `/api/monitor/start` | 启动实时监控 |
| POST | `/api/monitor/stop` | 停止实时监控 |
| GET | `/api/monitor/status` | 获取监控状态 |
| GET | `/api/monitor/alerts` | 获取告警列表 |
| POST | `/api/monitor/alerts/{id}/resolve` | 标记告警已处理 |

## 使用说明

1. **启动流量捕获**：在界面上选择网络接口，点击"开始捕获"
2. **启动实时监控**：点击"启动监控"按钮，系统将自动分析新流量
3. **查看告警**：检测到异常时，告警面板会自动显示
4. **处理告警**：点击告警卡片上的"处理"按钮标记已处理
5. **手动分析**：点击"启动 AI 流量审查"进行一次性分析

## 支持的 AI 模型

| 平台 | BASE_URL | MODEL_NAME |
|------|----------|------------|
| DeepSeek | `https://api.deepseek.com/v1` | `deepseek-chat` |
| 通义千问 | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| OpenAI | `https://api.openai.com/v1` | `gpt-4` |

## 设备类型识别

系统通过 MAC 地址前缀识别设备类型：

| MAC 前缀 | 设备类型 | 正常行为 |
|----------|----------|----------|
| 00:1A:2B | 智能电视 | 访问 80/443 端口的流媒体服务器 |
| 00:2A:3B | 扫地机器人 | 与厂商服务器通信，流量较小 |
| 00:3A:4B | 智能摄像头 | 使用 80/443/554 端口传输视频 |
| 00:4A:5B | 智能音箱 | 访问厂商 API，频繁小流量 |
| 00:5A:6B | 智能空调 | 与厂商服务器通信，流量很小 |
| 00:6A:7B | 智能门锁 | 与厂商服务器通信，流量极小 |

## 异常检测规则

1. **高危 IP 检测**：IP 以 `222.` 或 `45.` 开头标记为高危
2. **异常端口检测**：访问非标准高端口（>1000）视为异常
3. **大流量检测**：单包超过 10KB 视为数据外发

## 注意事项

1. 网络抓包需要管理员权限
2. 真实 AI 模式需要配置有效的 API Key
3. 监控间隔建议设置为 10-30 秒
4. 系统使用内存存储，重启后数据会丢失

## 许可证

MIT License