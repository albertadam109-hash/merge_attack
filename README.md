# 面向 APT 的告警降噪与优先级评分系统

这是一个可直接运行、可直接演示、可直接交付的软件项目，面向 SOC 场景下的 APT 告警压降、优先级评分、案件关联和处置流转。项目已经完成中文化界面、中文文档、可操作前端和持久化能力。

## 项目亮点

- 重复告警折叠：同类告警在时间窗口内自动合并，减少分析员重复处理。
- 良性上下文压制：扫描器、补丁、备份、服务账号等高噪声场景可自动压制。
- 可解释评分：输出 0-100 风险分，并展示每个评分组件的加减分原因。
- 案件关联：将多条高信号告警按主机、用户、指标、Campaign 和攻击阶段聚合成案件。
- 在线交互：支持页面内手工录入告警、即时评分、写入数据集、上传 JSON/CSV、修改评分策略、更新告警/案件流转。
- 登录与角色：内置管理员、分析员、应急响应三类演示账号。
- 持久化：评分策略、告警流转、案件流转保存在 SQLite 中。

## 当前完成的核心功能

### 1. 中文仪表盘

首页地址：

- `http://127.0.0.1:8000/`

页面展示：

- 总告警数、压降率、P1/P2 数量、案件数
- 优先级分布
- ATT&CK 战术分布
- 压制原因统计
- 时间线
- 关联案件
- 可研判告警队列
- 已压制事件队列
- 告警详情与评分拆解

### 2. 在线录入与交互

页面内已支持：

- 手工录入一条新告警并即时评分
- 将新告警直接写入当前数据集
- 上传 JSON / CSV 数据集替换当前看板数据
- 恢复系统内置演示数据
- 在线修改关键评分策略参数
- 更新告警流转状态、负责人、备注
- 更新案件流转状态、负责人、备注
- 点击案件展开时间轴，查看案件内告警序列

### 3. 登录与角色

演示账号：

- 管理员：`admin / admin123`
- 分析员：`analyst / analyst123`
- 应急响应：`ir / ir123`

权限说明：

- 匿名：可查看看板、调用即时评分
- 已登录用户：可写入告警、更新告警/案件流转
- 管理员：额外可上传数据集、重置数据集、修改评分策略

## 技术栈

- 后端：FastAPI
- 前端：Jinja2 + 原生 JavaScript + 自定义 CSS
- 持久化：SQLite
- 数据集：本地 JSON / CSV
- 测试：pytest + FastAPI TestClient

## 项目结构

```text
app/
  api/                路由接口
  services/           引擎、策略、仓库、SQLite 存储
  templates/          中文仪表盘页面
  web/static/         CSS 与 JavaScript
data/
  demo_alerts.json    内置演示数据
  active_alerts.json  当前运行数据集
  system.db           策略与流转持久化数据库
docs/
  architecture.md     架构说明
scripts/
  generate_demo_data.py
  run.ps1
tests/
  test_api.py
  test_scoring.py
```

## 快速启动

### 方式一：PowerShell 一键运行

```powershell
./scripts/run.ps1
```

### 方式二：手工启动

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python scripts/generate_demo_data.py
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

启动后访问：

- 根路径：`http://127.0.0.1:8000/`
- 登录页：`http://127.0.0.1:8000/login`
- 控制台：`http://127.0.0.1:8000/console`
- 接口文档：`http://127.0.0.1:8000/docs`

说明：

- 未登录访问根路径会自动跳转到登录页
- 登录成功后会自动跳转到控制台
- 退出登录后会自动返回登录页

## 内置演示数据

默认数据集包含三条 APT 风格攻击链和多类正常噪声：

- `Red Kestrel`
- `Coastal Lantern`
- `Mistral Fox`

当前默认输出结果：

- 原始告警：`24`
- 可研判告警：`15`
- 已压制告警：`9`
- 活跃案件：`3`

## 主要接口

### 认证与会话

- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/auth/me`

### 看板与告警

- `GET /api/dashboard`
- `GET /api/summary`
- `GET /api/alerts`
- `GET /api/alerts/{alert_id}`
- `POST /api/alerts/ingest`
- `PATCH /api/alerts/{alert_id}/workflow`

### 案件

- `GET /api/cases`
- `GET /api/cases/{case_id}`
- `PATCH /api/cases/{case_id}/workflow`

### 评分与策略

- `POST /api/score`
- `GET /api/policy`
- `PUT /api/policy`

### 数据集

- `POST /api/datasets/upload`
- `POST /api/datasets/reset`
- `POST /api/reload`

### 导出

- `GET /api/reports/alerts.csv`
- `GET /api/reports/cases.csv`

## 测试

```powershell
pytest
```

当前已验证：

- 核心压降逻辑
- 高危告警评分
- 案件关联
- 登录和权限
- 告警/案件流转更新
- 策略修改
- 数据集上传、重置、写入

## 交付说明

- 项目适合课程答辩、院系展示、内部演示或方案投标展示。
- 所有样例数据均为合成数据，不包含真实生产敏感信息。
- 如果后续要继续扩展，可接 SIEM、Kafka、ES、ClickHouse、数据库或工单系统。
