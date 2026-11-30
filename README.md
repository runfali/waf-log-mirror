# 雷池只读观测台（SafeLine Console）

部署在 `10.200.0.5:18081` 的雷池 WAF 只读工作台。它不直连生产数据库（同步经 SSH + 只读查询），不在生产机上加角色、索引、vhost 或任何配置；生产 `10.5.0.61` 的 WAF 与源站运行不受影响。

当前版本 `1.2.0`：新增工作台设置（修改密码、日间/夜间主题、通用 OpenAI 兼容模型配置）与 AI 研判。生产数据仍然只读；设置、密码和 AI 报告只写本机 SQLite，不触碰生产。

## 1. 架构

```
10.200.0.5 (console host)                     10.5.0.61 (production)
┌──────────────────────────────┐              ┌─────────────────────────┐
│ app.py  :18081               │              │ safeline-tengine :80/443│
│   ├─ static SPA              │              │ safeline-pg             │
│   ├─ /api/* JSON             │              │   └─ safeline-ce DB     │
│   └─ /api/export CSV         │              │                         │
│            │                 │   SSH (read) │                         │
│            ▼                 │  ┌──────────►│ docker exec psql        │
│ SQLite  /var/lib/.../        │  │           │   COPY (SELECT ...)     │
│ safeline.db                  │  │           │   session is READ ONLY  │
│            ▲                 │  │           │                         │
│ sync.py  ──┴─────────────────┼──┘           └─────────────────────────┘
│   every 5 min, incremental   │
└──────────────────────────────┘
```

- **同步**：`sync.py` 通过 SSH 到 `10.5.0.61`，执行 `docker exec safeline-pg psql`；会话先 `SET default_transaction_read_only=on`，然后只发一条 `COPY (SELECT ...)`。不写生产表、不建索引、不改配置。
- **增量**：以 `mgt_detect_log_basic.created_at` 为水位，每次回退 1 小时重叠窗口，按 `event_id` upsert，避免边界漏数。
- **本地镜像**：SQLite WAL，`/var/lib/safeline-console/safeline.db`；服务只读查询本地库。
- **凭据**：`/etc/safeline-console.env`（root:safeline-console 0640）；明文密码只写 `/root/safeline-console-credentials.txt`（0600）。

## 2. 部署

把整个目录传到 `10.200.0.5`，以 root 执行：

```bash
cd /root/safeline-console
bash deploy/install.sh
```

前提：`10.200.0.5` 的 `/root/.ssh/id_rsa`（或 `id_ed25519`）已获 `root@10.5.0.61` 授权；安装脚本会把公钥材料复制给服务账号并做一次真实 SSH 校验。

脚本会：创建 systemd 服务账号、安装代码与单元、生成凭据、起 API、做首次同步、启用 5 分钟 timer。重复执行会更新代码，但保留现有 `/etc/safeline-console.env` 与密码。

## 3. 访问

- URL：`http://10.200.0.5:18081`
- 账号：`admin`
- 密码：见 `/root/safeline-console-credentials.txt`
- 仅允许 RFC1918 内网与 localhost；登录失败 5 分钟内 8 次会临时限流。
- 会话 Cookie：HttpOnly、SameSite=Lax、12 小时。

## 4. 运维

```bash
systemctl status safeline-console.service
systemctl status safeline-console-sync.timer
journalctl -u safeline-console.service -f
journalctl -u safeline-console-sync.service -n 80 --no-pager
curl -fsS http://127.0.0.1:18081/healthz

# 手动触发同步（页面右上角也可）
systemctl start safeline-console-sync.service

# 查看镜像行数与水位
runuser -u safeline-console -- python3 - <<'PY'
import sqlite3
c=sqlite3.connect('/var/lib/safeline-console/safeline.db')
print(c.execute('select count(*), max(created_at) from events').fetchone())
print(c.execute('select * from sync_runs order by id desc limit 3').fetchall())
PY
```

## 5. 安全边界

- 生产端只读：`default_transaction_read_only=on` + `statement_timeout=30000`。
- 只导出 22 列；请求体截断 16 KB、请求头 4 KB、payload 8 KB，避免镜像无界膨胀。
- 工作台没有修改生产 WAF 的写 API；设置、密码和 AI 报告只写本机 SQLite，不写生产表、不改 WAF 配置。导出 CSV 会包含 payload / req_body / req_header，按敏感数据处理。
- 生产 WAF 的 80/443、tengine、pg 均不改动；同步只跑 `SELECT`。
- 不在 10.5.0.61 上新增数据库角色、索引、防火墙规则或 nginx 配置。

## 5.1 设置与 AI 研判

- 密码使用 PBKDF2-SHA256（260000 次迭代）保存；修改密码会递增会话版本，其他已登录会话立即失效。
- 主题保存在本机 `settings` 表，同时写浏览器 `localStorage` 以避免首屏闪烁。
- AI 模型支持任意 OpenAI 兼容的 `chat/completions` 接口；API Key 只以掩码回显，服务端保存于本机 SQLite。
- AI 请求只发送聚合统计（事件数、类型、站点、来源 IP、规则与趋势），不发送请求体、请求头、payload 或 query string。
- AI 报告是辅助结论，可能不准确；页面保留“不确定性”，报告仅保留最近 40 份。

## 6. 数据口径

- 攻击事件：`mgt_detect_log_basic`，请求上下文：`mgt_detect_log_detail`（按 `event_id` 一对一）。
- 恶意 IP 情报命中：`mgt_rule_detect_log_basic`，是独立口径，不与攻击事件相加。
- 处置统计取自事件的 action 字段，随 WAF 实际运行状态变化；工作台不写入、也不判断 WAF 模式，切到拦截后无需改代码。

## 7. 故障排查

| 现象 | 先看 |
|---|---|
| 页面 502/无法打开 | `systemctl status safeline-console`；`journalctl -u safeline-console -n 80` |
| 页面能开但无数据 | `systemctl status safeline-console-sync`；`journalctl -u safeline-console-sync -n 80` |
| 同步报 SSH 失败 | 服务账号的 key：`runuser -u safeline-console -- env HOME=/opt/safeline-console ssh root@10.5.0.61 hostname` |
| 同步报 psql 失败 | 生产容器是否 Up：`ssh root@10.5.0.61 'docker ps --filter name=safeline-pg'` |
| 登录 403 | 来源 IP 是否在 `ALLOW_CIDRS`；`ss -ltnp | grep 18081` |
| 导出中断 | 数据量大时用筛选缩小范围；CSV 为 chunked 流式输出 |

## 8. 设计说明

- 零第三方 Python 依赖（标准库 http.server + sqlite3），避免目标机装包与供应链面。
- 深色导航 + 可切换的浅色/深色内容区，KPI、趋势、类型 donut、站点/来源条形图，日志筛选/分页/详情抽屉，移动端折叠导航。
- 所有图表为本地 SVG，无 CDN、无外部字体、无外链；CSP 仅允许同源脚本。
- 同步与 API 分离：API 永不等待生产查询；同步失败不影响已有页面。
