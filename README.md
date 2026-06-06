# I-ought - IoT 流量智能审查系统 (v2.0 双模架构版)

基于大语言模型与多智能体协同的网络流量动态防御系统，旨在守护边缘物联网 (IoT) 的网络安全。

## 🏆 核心双模架构

系统已彻底解除与特定测试数据集（如 N-BaIoT）的耦合，全面升级为处理未知通用网络流的**双模泛化架构**：

```
┌─────────────────────────────────────────────────────────────┐
│                    前端界面 (HTML + JS)                      │
├─────────────────────────────────────────────────────────────┤
│                    FastAPI 后端服务                          │
├─────────────────────────────────────────────────────────────┤
│  ┌─────────────────────────┐   ┌─────────────────────────┐  │
│  │ 模块一：学习进化与联邦中心  │   │ 模块二：实时威胁检测引擎  │  │
│  │ (Offline & Learning)    │   │ (Online & Inference)    │  │
│  │                         │   │                         │  │
│  │ 泛化数据集吸纳与特征存储  │   │ 多智能体协同动态推断防线  │  │
│  │ (SQLite 动态基线画像)     │   │ (Sniffer/Analyst/Resp)  │  │
│  └─────────────────────────┘   └─────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## 🛠 技术栈

| 模块 | 技术 | 版本 | 用途 |
|------|------|------|------|
| 后端框架 | FastAPI | 0.104.1 | API 服务与路由 |
| 服务器 | Uvicorn | 0.24.0 | ASGI 服务器 |
| AI 框架 | LangChain | 0.1.10 | 智能体构建与大模型调度 |
| 数据持久化 | SQLite | Built-in | 边缘特征库 (`edge_features.db`) |
| 前端框架 | TailwindCSS | 3.x | 样式框架 (CDN) |
| 图标库 | FontAwesome | 6.x | 图标资源 (CDN) |

## ✨ 核心功能

### 1. 泛化知识库沉淀 (模块一)
- 支持通过 `/api/offline/ingest` 接口吸收带有任意 JSON 结构扩展特征的网络报文。
- 构建本地边缘 SQLite 动态基线画像。
- **联邦学习云边聚合**：模拟边缘网关将提取的高维特征进行降维加密并上传云端，通过联合学习获取全局最新防御能力。

### 2. 实时多智能体分析流水线 (模块二)
在接收到流量时，系统触发三步智能体流水线：
- **Sniffer Agent**: 捕获标准五元组和扩展特征。
- **Analyst Agent**: 
  - 融合外部**威胁情报 (TI)**，动态构建提示词。
  - 调用大模型 (LLM) 进行多维度的偏离度与信誉度分析。
  - 降级机制：提供无状态的**动态偏离度综合评分算法**，在断网时对流量偏离本地基线库（>30%特征偏离）的情况进行精确拦截。
- **Responder Agent**: 根据判定下发局域网二层物理隔离指令 (`bridge fdb append <MAC> dev br0 drop`)，并将最新特征入库反哺模块一。

## 📁 项目结构

```
I-ought/
├── backend/
│   ├── app/                 # FastAPI 服务与业务核心逻辑
│   │   ├── api/             # REST 接口 (含 offline.py)
│   │   ├── core/            # 多智能体流水线 (agents_swarm.py)
│   │   ├── db/              # SQLite 本地知识库 (edge_db.py)
│   │   └── services/        # 联邦同步模拟与数据源适配器
│   ├── iought-server.spec   # PyInstaller 编译配置文件
│   ├── main.py              # 启动入口点
│   └── requirements.txt     # 后端依赖
└── frontend/
    └── index.html           # 监控平台可视化控制台
```

## 🚀 快速开始

### 1. 安装依赖

```bash
cd backend
pip install --prefer-binary -r requirements.txt
```

### 2. 配置 API Key

编辑 `backend/app/main.py`，配置您的 AI 服务（默认 DeepSeek）：

```python
CONFIG = {
    "OPENAI_API_KEY": "sk-your-api-key",
    "OPENAI_BASE_URL": "https://api.deepseek.com/v1",
    "MODEL_NAME": "deepseek-chat"
}
```

### 3. 启动服务

**方式一：通过 Python 脚本运行（开发调试）**
```bash
cd backend
python app/main.py
```

**方式二：通过打包的 `.exe` 一键运行（生产部署推荐）**
系统已经为您配置了单文件编译脚本：
1. 在 `backend` 目录下执行编译：`pyinstaller iought-server.spec`
2. 将生成的 `dist/iought-server.exe` 移动到与 `frontend` 同级的项目根目录。
3. 双击运行 `iought-server.exe`。

### 4. 访问界面

打开浏览器访问：`http://localhost:8000`

## 许可证

MIT License