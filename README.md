# WAF Log Mirror

> 雷池 WAF 只读观测台（非官方）

WAF Log Mirror 是一个面向 [SafeLine / 雷池 WAF](https://github.com/chaitin/SafeLine) 的独立只读观测台。它把雷池的检测日志同步到一台独立的观测机，提供总览、攻击日志、规则分布、数据源诊断与可选的 AI 研判。

> 对外项目名与运行标识统一为 **WAF Log Mirror** / `waf-log-mirror`。

它不修改雷池数据库、不创建索引或角色、不改 WAF 配置；同步会话强制只读，只发送 `COPY (SELECT ...)`。

**版本** v1.4.0 · **许可证** MIT · **运行环境** Linux + Python 3.9+ · **第三方 Python 依赖** 无

> **非官方项目。** WAF Log Mirror 与北京长亭科技有限公司及其 SafeLine / 雷池团队没有隶属、合作、赞助、认证或背书关系。“SafeLine”“雷池”是其各自权利人的商标，本项目仅在说明兼容对象时使用。详见 [NOTICE.md](NOTICE.md) 与 [开源与法律声明](#开源与法律声明)。

## 目录

- [界面预览](#界面预览)
- [为什么做这个](#为什么做这个)
- [核心特性](#核心特性)
- [安全模型](#安全模型)
- [架构](#架构)
- [快速开始](#快速开始)
- [数据源配置](#数据源配置)
- [AI 研判（可选）](#ai-研判可选)
- [运维](#运维)
- [故障排查](#故障排查)
- [HTTP API](#http-api)
- [兼容性与已知边界](#兼容性与已知边界)
- [开源与法律声明](#开源与法律声明)
- [参与贡献](#参与贡献)
- [许可证](#许可证)

## 界面预览

> 截图拍摄于 v1.3.2，按 1440×1100 视口截取；左侧导航固定，右侧内容在页面内滚动。业务名称、站点、来源 IP、请求内容、SSH/数据库参数与 schema 指纹均已打码；界面使用通用 WAF 文案，仅用于说明兼容对象。

<table>
  <tr>
    <td width="50%"><img src="img/安全总览.png" alt="安全总览"><br><sub><b>安全总览</b>：KPI、趋势、攻击类型、站点与来源 Top。</sub></td>
    <td width="50%"><img src="img/攻击日志.png" alt="攻击日志"><br><sub><b>攻击日志</b>：筛选、分页、详情抽屉与 CSV 导出。</sub></td>
  </tr>
  <tr>
    <td><img src="img/规则与情报.png" alt="规则与情报"><br><sub><b>规则与情报</b>：规则命中 Top 100，每页 20 条；攻击类型字典。</sub></td>
    <td><img src="img/数据源诊断.png" alt="数据源诊断"><br><sub><b>数据源诊断</b>：连接、schema 指纹、缺失列、镜像覆盖与同步历史。</sub></td>
  </tr>
  <tr>
    <td><img src="img/AI研判.png" alt="AI 研判"><br><sub><b>AI 研判</b>：只发送聚合统计，输出保留不确定性，需人工复核。</sub></td>
    <td><img src="img/设置页.png" alt="设置"><br><sub><b>设置</b>：数据源、账号、主题、AI 与系统信息。</sub></td>
  </tr>
</table>

## 为什么做这个

雷池自带控制台适合日常防护，但当你要回答“过去 30 天哪类攻击在增长”“某个来源 IP 还打过哪些站点”“这条事件到底命中了什么、请求和响应长什么样”时，直接在生成库上做大范围筛选、排序和导出并不合适：既增加生产库压力，也不方便把历史数据留在本地做长期对照。

这个工作台把“观测”从“防护”里拆出来：

- **对生产只读**：同步进程使用只读事务，只执行 `COPY (SELECT ...)`，不建表、不建索引、不写配置。
- **本地可查**：SQLite 镜像保存检测事件与请求上下文，页面查询只打本地库；断网或生产维护时仍可回看。
- **把一条事件讲清楚**：URL、方法、状态码、命中内容、请求头/体、响应头/体、解码路径，按 `event_id` 关联展示。
- **升级不慌**：从 `information_schema` 探测列，缺可选列自动填空；雷池升级后通常不需要改代码。

## 核心特性

- **可配置数据源**：设置页填写 SSH / Docker / psql / 数据库参数，保存即生效；支持 SSH + Docker（雷池默认）、SSH + 主机 psql、本机 psql 三种方式。
- **只读优先**：每个 psql 会话先执行 `SET default_transaction_read_only=on`、`statement_timeout`、`lock_timeout`；不发送任何写语句。
- **schema 自适应**：探测 `mgt_detect_log_basic` / `mgt_detect_log_detail`；必需列缺失时拒绝连接，可选列缺失时自动填空。
- **字段级完整上下文**：URL、方法、状态码、命中内容、请求体、请求头、响应头、响应体、位置与解码路径；详情抽屉同时展示原始 `basic` / `detail` 行 JSON，不再按列截断。`event_id` 仍是页面关联键。
- **总览与检索**：KPI、小时/天趋势、攻击类型、站点与来源 Top、时间范围、站点/类型/风险/处置/来源/关键词筛选、分页与 CSV 导出。
- **规则与情报**：规则命中 Top 100，每页 20 条；服务端只查前 100，避免大表全量排序。
- **AI 研判（可选）**：兼容任意 OpenAI `chat/completions` 接口；只发送聚合统计，不发送请求体/头/payload；输出需人工复核。
- **设置**：修改密码、日间/夜间/跟随系统主题、SSH 密码与私钥内容加密保存、数据源测试与切换、二次确认清空本地镜像。
- **大屏适配**：1900px 以上自动加宽内容区，并同步提高字号、表格行高与控件高度；2K 下不必再放大浏览器。
- **数据源诊断**：连接摘要、schema 指纹与列、缺失列提示、本地镜像覆盖、同步历史与告警。
- **零第三方 Python 依赖**：标准库 `http.server` + `sqlite3`；本地 SVG 图表，无 CDN、无外部字体。

## 安全模型

### 对生产端

| 控制 | 实现 |
|---|---|
| 只读事务 | 每个 psql 会话执行 `SET default_transaction_read_only=on`；任何写语句会被 PostgreSQL 拒绝 |
| 只发查询 | 只发送 `COPY (SELECT ...)`；不建表、不建索引、不创建角色、不改 WAF/nginx 配置 |
| 超时保护 | `statement_timeout` 默认 120 秒（可配）；`lock_timeout` 5 秒；空闲事务超时 |
| 减少排序压力 | 只用主键 keyset：`WHERE b.id > :cursor ORDER BY b.id LIMIT 1000`，走 `mgt_detect_log_basic_pkey`，不在生成库上做大排序 |
| 增量游标 | 以 `basic.id` 为水位，每批最多 1000 行；整批写入本地 SQLite 后才推进 `last_source_id`，失败/被杀不会跳数据 |
| 初始回溯 | 首次同步默认只取最近 30 天；需要全部历史时显式执行 `sync.py --full-backfill` |

> 只读事务约束的是 SQL 会话，不会自动降低数据库账号本身的权限。生产环境仍建议给工作台一个仅有 `CONNECT`、`USAGE` 和两张日志表 `SELECT` 权限的数据库角色；`ssh_docker` 方式通过 SSH + Docker 进入容器，SSH 账号的权限也需要单独收紧。

### 对工作台自身

- **无修改雷池的写 API**；设置、密码、AI 报告只写本机 SQLite。
- **凭据**：`SECRET_KEY` 只存在 `/etc/waf-log-mirror.env`（0600/0640）；SSH 密码、粘贴的私钥内容和 AI API Key 都用 `SECRET_KEY` 派生密钥做认证加密后入库，页面只回显“已保存”。工作台不保存数据库密码。
- **登录与会话**：PBKDF2-SHA256（260,000 次）+ 随机会话 Cookie；会话内含独立 CSRF token，所有写接口要求 `X-CSRF-Token` 与 `application/json`；登录失败限流；改密或退出后旧会话立即失效。
- **网络**：默认只监听 `0.0.0.0:18081`，但仅允许 `ALLOW_CIDRS` 内的来源；公网访问请放在反向代理/内网网关之后，并终止 TLS。TLS 由反向代理终止时设置 `COOKIE_SECURE=1`，会话 Cookie 才会带 `Secure`，并返回 HSTS（`max-age=31536000`）。
- **敏感数据**：CSV 含 `payload` / `req_body` / `req_header` / `rsp_body` 等字段，按敏感数据管理；同步不再按列截断，原始 `basic` / `detail` 行 JSON 也保存在本地，磁盘占用会明显高于旧版。导出时仍会对以 `= + - @` 开头的单元格做公式转义，避免在 Excel 中执行。
- **凭据文件**：粘贴私钥会物化为数据目录下 `ssh-keys/<sha256>.key`（目录 0700、文件 0600）；保存新凭据后会清理不再引用的旧 key 文件，备份本地镜像时不要把 `ssh-keys/` 或 `ssh-askpass.sh` 一并打包。

## 架构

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
│ waf-log-mirror.db（本地镜像）      │ │        │   session READ ONLY      │
│            ▲                 │ │        │                          │
│ sync.py  ──┴─────────────────┼─┘        └──────────────────────────┘
│   每 5 分钟增量同步           │
└──────────────────────────────┘
```

- **同步**：`sync.py` 通过 SSH 到雷池主机，执行 `docker exec safeline-pg psql`（或配置的 psql 方式）；会话先设只读，再发一条 `COPY (SELECT ...)`。
- **增量**：以 `mgt_detect_log_basic.id` 为 keyset 游标，按 `id > last_source_id` 升序取批；每批 1000 行，整批 upsert 成功后才写 `last_source_id`，可捕获 `created_at` 很旧的晚到插入；SSH 复用 ControlMaster，瞬时连接错误自动退避重试。
- **全量回填**：首次安装或升级后执行 `python3 sync.py --full-backfill`，从 `id=0` 读到启动时固定的 `max(id)` 水位；中断后用同命令加 `--resume` 从 `last_source_id` 续跑；`event_id` upsert 保证幂等。
- **本地镜像**：SQLite WAL，默认 `/var/lib/waf-log-mirror/waf-log-mirror.db`；页面查询只读 SQLite，设置、密码与 AI 报告写本地库。`EVENT_RETENTION_DAYS` 默认 0（不自动清理），全量镜像请自行规划磁盘和备份。
- **切换数据源**：二次确认后在 `sync.lock` 保护下清空 `events` / `sync_state` / `sync_runs` / `ai_reports`，用 `secure_delete` + `VACUUM` 覆写旧页，再重新全量同步。

## 快速开始

要求：Linux、Python 3.9+、systemd、能 SSH 到雷池主机（或本机可直接执行 psql）。

```bash
git clone <your-repo-url> waf-log-mirror
cd waf-log-mirror

# 方式 A：首次安装时播种数据源（推荐）
WAF_HOST=waf.example.com SSH_USER=root bash deploy/install.sh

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
| `COOKIE_SECURE` | 0 | 反向代理终止 TLS 后设为 1，会话 Cookie 加 `Secure` |
| `SESSION_HOURS` | 12 | 登录会话有效期 |
| `AI_ALLOWED_HOSTS` | 空 | 可选，逗号分隔的模型主机白名单；支持 `.example.com` 后缀 |
| `AI_ALLOW_PRIVATE_NETWORKS` | 0 | 允许模型地址指向回环/私网；默认拒绝，避免 SSRF 与 Key 外送 |
| `AI_TIMEOUT_SECONDS` | 120 | AI 请求超时默认值；设置页可覆盖（5–1800 秒） |
| `AI_GROUNDED_MODE` | 1 | 有据模式：事实包 + F 编号 + 服务端校验；设为 0 回退旧提示词 |
| `EVENT_RETENTION_DAYS` | 0 | 本地事件保留天数；0 表示不自动清理 |
| `SSH_HOST_KEY_CHECKING` | yes | SSH 主机密钥策略；首次接入请先预置 `known_hosts` |

脚本会创建 `waf-log-mirror` 系统账号、安装代码与 systemd 单元、生成登录凭据、启动 API、执行首次同步（若配置了 `WAF_HOST`），并启用 5 分钟 timer。重复执行会更新代码，保留现有 env、本地镜像和密码；升级前建议先备份。

### 访问与首次配置

- URL：`http://<console-host>:18081`
- 账号：`admin`
- 初始密码：见 `/root/waf-log-mirror-credentials.txt`（0600）
- 仅允许 `ALLOW_CIDRS` 内的来源；登录失败 5 分钟内 8 次会临时限流；会话 12 小时。

首次登录后：

1. 打开“设置 → 数据源”，选择连接方式并填写参数。
2. 点“仅测试连接”确认只读会话与 schema；再点“测试并保存”。
3. 若本地已有数据，切换数据源会二次确认并清空本地镜像、重新全量同步。
4. “数据源诊断”可查看 schema 指纹、缺失列和同步历史。

## 数据源配置

| 连接方式 | 适用场景 | 必填 |
|---|---|---|
| `ssh_docker` | 雷池用 Docker 部署（默认） | SSH 主机/用户/认证、容器名、DB 用户/库 |
| `ssh_psql` | 雷池主机可直连 PostgreSQL | SSH 主机/用户/认证、psql 路径、DB 用户/库/主机/端口 |
| `local_psql` | 工作台与 PostgreSQL 同机 | psql 路径、DB 用户/库/主机/端口 |

- **SSH 认证**支持私钥路径、直接粘贴私钥内容或密码。粘贴的私钥用 `SECRET_KEY` 派生密钥加密入库（`source_ssh_key_enc`），运行时落到数据目录的 `ssh-keys/<sha256>.key`（目录 0700、文件 0600）；页面只显示“已粘贴（加密）”。同时存在路径和粘贴内容时优先使用粘贴内容；清除粘贴内容后回退到路径。保存新凭据后会清理不再引用的旧 key 文件。
- **SSH 密码**同样加密入库；密码输入框留空表示保留已保存密码。数据源身份变化（主机、用户、端口、认证方式等）时，必须重新输入密码。
- **SSH 主机密钥**默认 `StrictHostKeyChecking=yes`。首次接入前，请以运行账号预置 `known_hosts`：`runuser -u waf-log-mirror -- ssh-keyscan -H <host> >> /opt/waf-log-mirror/.ssh/known_hosts`；确认指纹后再同步。`SSH_HOST_KEY_CHECKING=accept-new` 仅建议在受控内网临时使用。
- **保存无变化配置**不会重新连接生产库；只有主机/认证/凭据或 schema 变化时才探测。切换数据源仍会二次确认并重建本地镜像。
- **数据库密码不由工作台保存**；`ssh_psql` / `local_psql` 请通过 `.pgpass`、peer/trust 或受限数据库角色解决认证。
- **切换数据源**必须二次确认；后端在 `sync.lock` 保护下清空本地镜像，并用 `secure_delete` + `VACUUM` 覆写旧页，避免旧请求内容残留。
- **只读会话**的 `statement_timeout` 默认 120 秒，可在页面调整；`lock_timeout` 固定 5 秒，避免阻塞生产。
- **首次回溯**默认 30 天，可在页面调整；需要完整历史时在镜像机执行 `python3 sync.py --full-backfill`。后续定时任务只走 `basic.id` 增量。

## AI 研判（可选）

设置页可配置任意 OpenAI 兼容接口：

- Base URL（例如 `https://api.example.com/v1`）、模型名、API Key。Key 加密保存在本地 SQLite，旧版明文行会在启动时自动迁移。
- 最大输出默认 16384（上限 262144），思考深度默认 `low`（可选 `low`/`medium`/`high`），超时默认 120 秒（5–1800）。三项均可在设置页调整；最大输出与思考深度会同时影响耗时和费用。
- 每次生成都会保存为历史卡片，按生成日期分组；可展开回看摘要、发现、建议和边界说明。生成中切换到其他页面，返回后仍会显示“正在生成”并继续轮询。
- 如果返回空内容且 `finish_reason=length`，通常是思考过程耗尽了输出额度：优先降低思考深度或提高最大输出，而不是只调大超时。
- 更换 Base URL 时必须重新输入 API Key；测试连接不会把已保存的 Key 发往请求体里的新地址。
- 默认拒绝回环、私网、链路本地和云元数据地址，避免 SSRF；确需使用本地模型时设置 `AI_ALLOW_PRIVATE_NETWORKS=1`，或用 `AI_ALLOWED_HOSTS` 精确放行。模型请求不跟随重定向，错误信息不回报上游响应体。
- 有据模式默认开启：后端先算约 30–40 条编号事实（F01 起），模型只能引用这些事实；服务端会过滤未知编号、校验 metrics 数字、按 URL/来源覆盖率限制结论，并把“攻击成功/失陷”等无结果证据的表述降级为推断。设置 `AI_GROUNDED_MODE=0` 可回退旧提示词。
- 页面会显示事实覆盖率、数据截至时间和每条发现的证据编号；证据不足的发现会被丢弃或降级，不会展示未校验的模型原文。
- URL 事实同时给出原始 Top12、模板 Top12（长数字/UUID 归一为 `{id}`）和“站点+首段路径”Top20（首段数字/UUID 归一，模块级高覆盖视图），三者分别计算覆盖率；新增来源 IP、规则、URL 模板和“同一 IP+规则 ≤3 次”的罕见高危组合只在镜像覆盖同一数据源且数据足够时输出，否则明确写“不可用”。
- 设置页新增“发送原始请求样本（脱敏）”开关，默认关闭。开启后最多发送 6 条高风险事件的 payload/请求体/响应体片段（先脱敏、再截断，单条≤3.2KB、总量≤20KB），只作线索、不作为证据；不勾选时请求体中完全没有 raw 字段。开启前请确认外部模型的合规与留存策略。
- 报告保存在本地 SQLite，最多保留 40 份；页面会标注“不确定性”，请人工复核。
- Phase 0 只读评测脚本：`scripts/ai_accuracy_check.py --data-dir /var/lib/waf-log-mirror --out /root/ai-accuracy.json`；加 `--live` 才会调用模型（会计费），默认只测事实包构建与覆盖率。
- 第三方模型服务仍可能记录请求；不要把 API Key 交给不可信服务，也不要让 AI 成为唯一判断依据。

## 运维

```bash
systemctl status waf-log-mirror.service
systemctl status waf-log-mirror-sync.timer
journalctl -u waf-log-mirror.service -f
journalctl -u waf-log-mirror-sync.service -n 80 --no-pager
curl -fsS http://127.0.0.1:18081/healthz

# 手动同步
systemctl start waf-log-mirror-sync.service

# 全量回填（从 id=0 到启动时水位；只读 WAF，可重复执行）
sudo -u waf-log-mirror python3 /opt/waf-log-mirror/sync.py --full-backfill

# 中断后续跑（从 sync_state.last_source_id 继续）
sudo -u waf-log-mirror python3 /opt/waf-log-mirror/sync.py --full-backfill --resume
```

备份本地镜像（不备份生产）：

> 备份产物只包含 SQLite 镜像与设置；不要打包 `ssh-keys/`、`ssh-askpass.sh` 或 `/etc/waf-log-mirror.env`，前者是物化私钥，后者含 `SECRET_KEY`。

```bash
systemctl stop waf-log-mirror.service
python3 - <<'PY'
import sqlite3
src = sqlite3.connect('/var/lib/waf-log-mirror/waf-log-mirror.db')
dst = sqlite3.connect('/root/waf-log-mirror-backup.db')
src.backup(dst)
dst.close(); src.close()
PY
systemctl start waf-log-mirror.service
```

本地镜像检查：

```bash
runuser -u waf-log-mirror -- python3 - <<'PY'
import sqlite3
c = sqlite3.connect('/var/lib/waf-log-mirror/waf-log-mirror.db')
print(c.execute('select count(*), min(created_at), max(created_at) from events').fetchone())
print(c.execute('select id, started_at, finished_at, status, rows, error from sync_runs order by id desc limit 5').fetchall())
PY
```

重置登录密码：登录后在“设置 → 账号安全”修改；忘记密码时删除 `settings` 表中的 `password_hash`，保留 `PASSWORD_HASH` 并重启服务，或用安装脚本重新生成 env（会清空本地密码覆盖）。

## 故障排查

| 现象 | 先看 |
|---|---|
| 页面打不开 | `systemctl status waf-log-mirror`；端口是否被占用 |
| 有页面无数据 | `systemctl status waf-log-mirror-sync`；“数据源诊断”的告警与同步历史 |
| SSH 失败 | 服务账号能否 SSH：`runuser -u waf-log-mirror -- env HOME=/opt/waf-log-mirror ssh <user>@<host> hostname` |
| psql 失败 | 容器是否 Up、`docker exec <container> psql -U <user> -d <db> -c 'select 1'` |
| 数据源测试报“不是只读模式” | 连接串/代理是否改写了会话；工作台会拒绝非只读会话 |
| schema 报必需字段缺失 | 目标库不像雷池检测日志表；确认库名/表名 |
| 登录 403 | 来源 IP 是否在 `ALLOW_CIDRS`；`ss -ltnp \| grep 18081` |
| 导出中断 | 用筛选缩小范围；CSV 为 chunked 流式输出 |

## HTTP API

以下接口均需登录 Cookie；除 `POST /api/login` 外，所有 `POST` 还要求 `Content-Type: application/json`，并携带从 `GET /api/meta` 获取的 `X-CSRF-Token`。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/login` | `{username,password}` |
| GET | `/api/overview` | 总览 |
| GET | `/api/logs` | 日志筛选/分页 |
| GET | `/api/log/<event_id>` | 事件详情 |
| GET | `/api/meta` | 站点/类型/风险/主题/数据源摘要与 `csrf_token` |
| GET | `/api/rules` | 规则与类型分布 |
| GET | `/api/export` | CSV 流式导出 |
| GET/POST | `/api/settings` | 主题、AI、数据源摘要 |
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

## 兼容性与已知边界

- 只适配 SafeLine 的 `mgt_detect_log_basic` / `mgt_detect_log_detail` 结构，不做任意 PostgreSQL 表的 ETL。
- 不同雷池版本字段可能增减；工作台按列存在性兼容，但不会推断未知字段语义。已在雷池 v9.4.7 / PostgreSQL 15.18 上验证。
- 初始回溯默认 30 天；历史更久的数据请在设置页调整后再切源重建，或直接查询生产。
- 本地镜像是观测副本，不替代雷池自身的审计、告警和拦截；删除本地库不会影响生产。
- AI 输出可能不准确，页面保留“不确定性”，请人工复核。
- 本项目不是实时告警系统；同步间隔默认 5 分钟，事件进入镜像有延迟。

## 开源与法律声明

> 以下是工程侧风险提示，不构成法律意见。公开分发、商业使用或商业集成前，请让法务复核商标、上游许可证、雷池个人版协议与数据合规。

### 非官方声明

WAF Log Mirror 是独立第三方工具，与北京长亭科技有限公司及其 SafeLine / 雷池团队没有隶属、合作、赞助、认证或背书关系。项目名称使用中性名称 WAF Log Mirror；README、界面中提及的“SafeLine”“雷池”仅用于说明兼容对象，相关商标、产品名称和品牌归其权利人所有。本项目不使用长亭官方 Logo，也不代表官方发行版。

### 上游许可证

- SafeLine 本身在 GitHub 以 **GPL-3.0** 发布（[仓库](https://github.com/chaitin/SafeLine)、[GPL-3.0 文本](https://www.gnu.org/licenses/gpl-3.0.html)）；GPL-3.0 的权利义务针对 SafeLine 及其衍生作品。
- 本仓库代码为独立实现，以 **MIT** 发布；不包含 SafeLine 源代码、镜像、官方 Logo 或文档副本。
- 本仓库通过公开信息与只读 schema 探测实现数据库兼容；表名、列名、攻击类型编号等属于互操作所需的接口信息。
- 如果你把本仓库与 SafeLine 一起分发，或修改/再分发 SafeLine 本身，请自行遵守 GPL-3.0 与长亭的许可条款。

### 雷池个人版 / 商业授权

- 雷池个人版协议明确禁止商业用途，并限制逆向工程、修改、衍生、再分发等行为；如果你使用的是个人版，商业环境请购买专业版/商业授权。若你使用的是专业版/商业版，以你与长亭签署的商业合同为准。参考：[个人版使用协议](https://help.waf-ce.chaitin.cn/node/01973fc6-dfad-745a-8bb4-4ceb97fcd967)、[版本与价格](https://waf-ce.chaitin.cn/version)。
- 注意：SafeLine 公开仓库采用 GPL-3.0，而个人版协议又限制修改、衍生和商业使用；专业版/商业版另有合同条款。不同版本与 GPL-3.0 的适用关系存在不确定性，本项目不作法律判断，商业使用前请让法务确认。
- 本工具不改变、不绕过、也不替代 SafeLine 的授权；它只读取你已经有权访问的数据库。
- 不要把本工具用于规避雷池的技术限制或授权限制。

### 商标

“SafeLine”“雷池”等名称、标识和品牌归北京长亭科技有限公司或其关联公司所有。本项目仅在描述兼容对象时使用这些名称，不主张任何商标权，也不表示官方认可。若你 fork 或再分发，请保留本声明，并避免使用长亭 Logo、官方视觉或容易让用户误认为官方产品的名称。参考：[长亭法律声明](https://www.chaitin.cn/html/legal.html)。

### 数据与隐私

- 检测日志可能包含 IP、URL、Header、Body、Cookie、Token 等敏感数据；部署、导出和公开截图前必须脱敏。
- 本项目默认只把数据写入本地 SQLite；AI 功能只发送聚合统计，不发送请求体/头/payload，但仍需自行评估第三方模型服务的合规性。
- 仓库中的截图已脱敏：业务名称、站点、来源 IP、请求内容、SSH/数据库参数与 schema 指纹均已打码；公开使用前仍建议改用自己环境的演示数据。
- 处理日志时请遵守适用的数据保护法律（如个人信息保护法、GDPR）及你所在组织的安全政策。

### 不是法律意见

以上内容用于帮助理解工程与合规边界，不构成法律意见，也不保证任何特定使用的合法性。若你计划商业分发、商业托管或以本项目为基础提供收费服务，请先取得专业法律意见，并确认雷池商业授权。

## 参与贡献

- 欢迎提交 issue / PR，但请不要粘贴真实日志、IP、域名、Cookie、Token、私钥或生产配置。
- 提交前至少运行：

```bash
python3 -m py_compile app.py sync.py store.py config.py source.py crypto.py
node --check static/app.js
bash -n deploy/install.sh
```

- 本项目不接受要求绕过雷池授权、技术限制或生产写权限的贡献。

## 许可证

WAF Log Mirror 代码以 [MIT](LICENSE) 许可证发布。SafeLine 是独立项目，遵循其 GPL-3.0 许可证；本项目不包含 SafeLine 源码。第三方声明与非官方说明见 [NOTICE.md](NOTICE.md)，安全报告方式见 [SECURITY.md](SECURITY.md)。
