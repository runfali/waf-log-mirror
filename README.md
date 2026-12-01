# 雷池只读观测台（SafeLine Console）

一个面向 [SafeLine 雷池 WAF](https://github.com/chaitin/SafeLine) 的只读观测工作台：把检测日志同步到一台独立的观测机，提供总览、攻击日志、规则分布、数据源诊断与可选的 AI 研判。

它不修改雷池数据库、不创建索引/角色、不改 WAF 配置；同步会话强制只读，只发送 `COPY (SELECT ...)`。

当前版本：**v1.3.1**

## 1. 特性

- **可配置数据源**：设置页填写 SSH / Docker / psql / 数据库参数，保存即生效；支持 SSH + Docker（雷池默认）、SSH + 主机 psql、本机 psql 三种方式。
- **只读优先**：每个 psql 会话先执行 `SET default_transaction_read_only=on`、`statement_timeout`、`lock_timeout`；不发送任何写语句。
- **schema 自适应**：从 `information_schema` 探测 `mgt_detect_log_basic` / `mgt_detect_log_detail`；必需列缺失时拒绝连接，可选列缺失时自动填空，雷池升级后通常无需改代码。
- **完整请求上下文**：URL、方法、状态码、命中内容、请求体、请求头、响应头、响应体、位置与解码路径；详情抽屉按 event_id 查询。
- **总览与检索**：KPI、小时/天趋势、攻击类型、站点与来源 Top、时间范围、站点/类型/风险/处置/来源/关键词筛选、分页与 CSV 导出。
- **规则与情报**：规则命中 Top 100，每页 20 条；服务端只查前 100，避免大表全量排序。
- **AI 研判（可选）**：兼容任意 OpenAI `chat/completions` 接口；只发送聚合统计，不发送请求体/头/payload；输出需人工复核。
- **设置**：修改密码、日间/夜间/跟随系统主题、SSH 密码与私钥内容加密保存、数据源测试与切换、二次确认清空本地镜像。
- **数据源诊断**：连接摘要、schema 指纹与列、缺失列提示、本地镜像覆盖、同步历史与告警。
- **零第三方 Python 依赖**：标准库 `http.server` + `sqlite3`；本地 SVG 图表，无 CDN、无外部字体。

## 2. 架构

```
观测机（本工作台）                         雷池 WAF 主机
┌──────────────────────────────┐          ┌──────────────────────────┐
│ app.py  :18081               │          │ tengine :80/443          │
│   ├─ static SPA              │          │ safeline-pg              │
│   ├─ /api/* JSON             │          │   └─ safeline-ce DB      │
│   └─ /api/export CSV         │          │                          │
│            │                 │  SSH(只读) │                          │
│            ▼                 │ ┌───────►│ docker exec psql         │
│ SQLite /var/lib/.../        │ │        │   COPY (SELECT ...)      │
│ safeline.db（本地镜像）      │ │        │   session READ ONLY      │
│            ▲                 │ │        │                          │
│ sync.py  ──┴─────────────────┼─┘        └──────────────────────────┘
│   每 5 分钟增量同步           │
└──────────────────────────────┘
```

- **同步**：`sync.py` 通过 SSH 到雷池主机，执行 `docker exec safeline-pg psql`（或配置的 psql 方式）；会话先设只读，再发一条 `COPY (SELECT ...)`。
- **增量**：以 `created_at`（缺失时回退 `timestamp`）为水位，每次回退 1 小时重叠窗口，按 `event_id` upsert，避免边界漏数。
- **本地镜像**：SQLite WAL，默认 `/var/lib/safeline-console/safeline.db`；页面只读 SQLite。
- **凭据**：`/etc/safeline-console.env` 保存 `SECRET_KEY`、登录密码哈希等；SSH 密码用 `SECRET_KEY` 派生密钥加密后存本地 SQLite，页面只回显“已保存”。

## 3. 部署

要求：Linux、Python 3.9+、systemd、能 SSH 到雷池主机（或本机可直接执行 psql）。

```bash
# 方式 A：首次安装时播种数据源（推荐）
cd safeline-console
WAF_HOST=10.0.0.10 SSH_USER=root bash deploy/install.sh

# 方式 B：先安装，再在页面“设置 → 数据源”里填写
bash deploy/install.sh
```

可选环境变量：

| 变量 | 默认 | 说明 |
|---|---|---|
| `PORT` | 18081 | 工作台监听端口 |
| `WAF_HOST` | 空 | 雷池主机；为空则首次启动后由页面配置 |
| `SSH_USER` | root | SSH 用户 |
| `SSH_HOST` | `$SSH_USER@$WAF_HOST` | 完整 SSH 目标，可覆盖 |
| `SSH_KEY` | 自动查找 | 首次播种时复制的私钥路径 |
| `CONSOLE_HOST` | 自动探测 | 凭据文件/提示中的访问地址 |
| `ALLOW_CIDRS` | RFC1918 + localhost | 允许访问工作台的网段 |

脚本会创建 `safeline-console` 系统账号、安装代码与 systemd 单元、生成登录凭据、启动 API、执行首次同步（若配置了 `WAF_HOST`），并启用 5 分钟 timer。重复执行会更新代码，保留现有 env、本地镜像和密码。

## 4. 访问与首次配置

- URL：`http://<console-host>:18081`
- 账号：`admin`
- 初始密码：见 `/root/safeline-console-credentials.txt`（0600）
- 仅允许 `ALLOW_CIDRS` 内的来源；登录失败 5 分钟内 8 次会临时限流；会话 12 小时。

首次登录后：

1. 打开“设置 → 数据源”，选择连接方式并填写参数。
2. 点“仅测试连接”确认只读会话与 schema；再点“测试并保存”。
3. 若本地已有数据，切换数据源会二次确认并清空本地镜像、重新全量同步。
4. “数据源诊断”可查看 schema 指纹、缺失列和同步历史。

## 5. 数据源配置说明

| 连接方式 | 适用场景 | 必填 |
|---|---|---|
| `ssh_docker` | 雷池用 Docker 部署（默认） | SSH 主机/用户/认证、容器名、DB 用户/库 |
| `ssh_psql` | 雷池主机可直连 PostgreSQL | SSH 主机/用户/认证、psql 路径、DB 用户/库/主机/端口 |
| `local_psql` | 工作台与 PostgreSQL 同机 | psql 路径、DB 用户/库/主机/端口 |

- SSH 认证支持私钥路径、直接粘贴私钥内容或密码。粘贴的私钥用 `SECRET_KEY` 派生密钥加密入库（`source_ssh_key_enc`），运行时落到数据目录的 `ssh-keys/<sha256>.key`（目录 0700、文件 0600）；页面只显示“已粘贴（加密）”。同时存在路径和粘贴内容时优先使用粘贴内容；清除粘贴内容后回退到路径。
- SSH 密码同样加密入库；密码输入框留空表示保留已保存密码。
- 切换数据源必须二次确认；后端在 `sync.lock` 保护下清空 `events` / `sync_state` / `sync_runs` / `ai_reports`，并用 `secure_delete` + `VACUUM` 覆写旧页，避免旧请求内容残留。
- 同步只读会话的 `statement_timeout` 默认 120 秒，可在页面调整；`lock_timeout` 固定 5 秒，避免阻塞生产。
- 首次回溯默认 30 天，可在页面调整；后续走增量。

## 6. 安全边界

- **生产端**：只发 `SELECT` / `COPY (SELECT ...)`；不改表、索引、角色、防火墙、nginx 或 WAF 配置。
- **工作台**：无修改雷池的写 API；设置、密码、AI 报告只写本机 SQLite。
- **导出**：CSV 含 `payload` / `req_body` / `req_header` / `rsp_body` 等敏感字段，请按敏感数据处理。
- **截断**：请求体 16 KB、响应体 16 KB、请求/响应头 4 KB、payload 8 KB、query/location 4/2 KB，避免镜像无界增长。
- **密钥**：`SECRET_KEY` 为空时拒绝启动；修改它会导致已保存的 SSH 密码无法解密（需在设置页重新输入）。
- **网络**：默认仅内网访问；如需 HTTPS，请在前置反向代理终止 TLS，工作台自身保持 HTTP。

## 7. 运维

```bash
systemctl status safeline-console.service
systemctl status safeline-console-sync.timer
journalctl -u safeline-console.service -f
journalctl -u safeline-console-sync.service -n 80 --no-pager
curl -fsS http://127.0.0.1:18081/healthz

# 手动同步
systemctl start safeline-console-sync.service
```

本地镜像检查：

```bash
runuser -u safeline-console -- python3 - <<'PY'
import sqlite3
c = sqlite3.connect('/var/lib/safeline-console/safeline.db')
print(c.execute('select count(*), min(created_at), max(created_at) from events').fetchone())
print(c.execute('select id, started_at, finished_at, status, rows, error from sync_runs order by id desc limit 5').fetchall())
PY
```

重置登录密码：登录后在“设置 → 账号安全”修改；忘记密码时删除 `settings` 表中的 `password_hash`，保留 `PASSWORD_HASH` 并重启服务，或用安装脚本重新生成 env（会清空本地密码覆盖）。

## 8. 故障排查

| 现象 | 先看 |
|---|---|
| 页面打不开 | `systemctl status safeline-console`；端口是否被占用 |
| 有页面无数据 | `systemctl status safeline-console-sync`；“数据源诊断”的告警与同步历史 |
| SSH 失败 | 服务账号能否 SSH：`runuser -u safeline-console -- env HOME=/opt/safeline-console ssh <user>@<host> hostname` |
| psql 失败 | 容器是否 Up、`docker exec <container> psql -U <user> -d <db> -c 'select 1'` |
| 数据源测试报“不是只读模式” | 连接串/代理是否改写了会话；工作台会拒绝非只读会话 |
| schema 报必需字段缺失 | 目标库不像雷池检测日志表；确认库名/表名 |
| 登录 403 | 来源 IP 是否在 `ALLOW_CIDRS`；`ss -ltnp | grep 18081` |
| 导出中断 | 用筛选缩小范围；CSV 为 chunked 流式输出 |

## 9. HTTP API（均需登录 Cookie）

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/login` | `{username,password}` |
| GET | `/api/overview` | 总览 |
| GET | `/api/logs` | 日志筛选/分页 |
| GET | `/api/log/<event_id>` | 事件详情 |
| GET | `/api/meta` | 站点/类型/风险/主题/数据源摘要 |
| GET | `/api/rules` | 规则与类型分布 |
| GET | `/api/export` | CSV 流式导出 |
| GET/POST | `/api/settings` | 主题与 AI 配置 |
| POST | `/api/settings/password` | 修改密码 |
| POST | `/api/source/test` | 测试数据源（不保存） |
| POST | `/api/source` | 保存数据源；切换需 `confirm_rebuild=true` |
| POST | `/api/source/rebuild` | 清空本地镜像并重新同步（需 `confirm_rebuild=true`） |
| GET | `/api/diagnostics` | 诊断摘要 |
| POST | `/api/diagnostics/probe` | 重新探测 schema |
| POST | `/api/sync` | 触发同步 |
| GET | `/api/sync/status` | 同步状态 |
| POST | `/api/ai/test` `/api/ai/analyze` | AI 测试/研判 |
| GET | `/api/ai/latest` | 最近研判 |

## 10. 已知边界

- 只适配 SafeLine 的 `mgt_detect_log_basic` / `mgt_detect_log_detail` 结构，不做任意 PostgreSQL 表的 ETL。
- 不同雷池版本字段可能增减；工作台按列存在性兼容，但不会推断未知字段语义。
- 本地镜像是观测副本，不替代雷池自身的审计与告警；删除本地库不会影响生产。
- AI 输出可能不准确，页面保留“不确定性”，请人工复核。

## 11. 许可证

本工作台代码以 MIT 许可证发布。SafeLine 本身是独立项目，遵循其 GPL-3.0 许可证；本项目不包含 SafeLine 源码。
