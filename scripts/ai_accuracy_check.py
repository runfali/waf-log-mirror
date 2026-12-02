#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Phase 0 accuracy baseline for the WAF AI analyst.

Read-only with respect to the event database: SQLite mode=ro + query_only.
Writes only the JSON report / optional fact snapshots requested by flags.
"""
import argparse
import json
import os
import sqlite3
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _zone():
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo("Asia/Shanghai")
    except Exception:
        return timezone(timedelta(hours=8))


TZ = _zone()


def _load_app(data_dir, env_file):
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root))
    os.environ["WAF_LOG_MIRROR_DATA_DIR"] = str(data_dir)
    os.environ["WAF_LOG_MIRROR_ENV_FILE"] = str(env_file)
    import app  # noqa: E402
    return app


def _connect_readonly(db_path):
    p = Path(db_path)
    if not p.is_file():
        raise SystemExit("database not found: %s" % p)
    uri = "file:%s?mode=ro" % p.resolve().as_posix()
    conn = sqlite3.connect(uri, uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON")
    return conn


def _windows(count):
    today = datetime.now(TZ).date()
    return [today - timedelta(days=i) for i in range(count, 0, -1)]


def _qs_for(day):
    text = day.strftime("%Y-%m-%d")
    return {"range": ["custom"], "start": [text], "end": [text]}


def _legacy_messages(context, focus):
    schema = (
        '{"summary":"","findings":[{"title":"","detail":"","evidence":""}],'
        '"recommendations":[{"priority":"P0|P1|P2","action":"","reason":""}],"caveats":[""]}'
    )
    system = (
        "你是 Web 应用安全分析师。只依据用户提供的只读聚合统计做研判，不得编造统计中没有的 IP、站点、数字或攻击事实。"
        "必须区分事实与推断，证据只引用给定数据。建议要具体、可执行，并与数据规模相匹配。"
        "只输出一个 JSON 对象，不要 Markdown 代码块，不要额外解释。JSON 结构：" + schema
    )
    user = "关注点：" + (focus or "整体攻击态势、风险优先级与下一步处置建议") + "\n只读聚合数据：\n" + json.dumps(context, ensure_ascii=False)
    return [{"role": "system", "content": system}, {"role": "user", "content": user}]


def _legacy_context(ctx):
    return {k: v for k, v in ctx.items() if k not in ("facts", "coverage", "coverage_detail", "freshness")}


def _score(report, facts, mode):
    ids = {f.get("id") for f in (facts or []) if f.get("id")}
    findings = report.get("findings") if isinstance(report, dict) else []
    findings = findings if isinstance(findings, list) else []
    refs = []
    metric_count = 0
    metric_mismatch = 0
    grounded_findings = 0
    for item in findings:
        if not isinstance(item, dict):
            continue
        ev = item.get("evidence_ids")
        if isinstance(ev, list):
            refs.extend([x for x in ev if isinstance(x, str)])
            if any(x in ids for x in ev):
                grounded_findings += 1
        metrics = item.get("metrics")
        if isinstance(metrics, list):
            for m in metrics:
                if not isinstance(m, dict):
                    continue
                metric_count += 1
                fact = next((f for f in facts if f.get("id") == m.get("fact_id")), None)
                if fact is None or not isinstance(fact.get("value"), (int, float)):
                    metric_mismatch += 1
                else:
                    try:
                        if abs(float(m.get("value")) - float(fact.get("value"))) > 0.01:
                            metric_mismatch += 1
                    except Exception:
                        metric_mismatch += 1
    unknown = [x for x in refs if x not in ids]
    return {
        "json_valid": isinstance(report, dict),
        "findings": len(findings),
        "evidence_refs": len(refs),
        "unknown_refs": len(unknown),
        "grounded_findings": grounded_findings,
        "citation_rate": round(grounded_findings / len(findings), 3) if findings else 0.0,
        "metric_checks": metric_count,
        "metric_mismatch": metric_mismatch,
        "summary_chars": len(str(report.get("summary") or "")) if isinstance(report, dict) else 0,
        "validator": report.get("_validator") if isinstance(report, dict) else None,
    }


def _summ(values):
    vals = sorted(float(x) for x in values if x is not None)
    if not vals:
        return {"n": 0, "avg": None, "p50": None, "p95": None, "min": None, "max": None}

    def pick(q):
        return vals[min(len(vals) - 1, max(0, int(round(q * (len(vals) - 1)))))]

    return {"n": len(vals), "avg": round(sum(vals) / len(vals), 2),
            "p50": round(statistics.median(vals), 2), "p95": round(pick(0.95), 2),
            "min": round(vals[0], 2), "max": round(vals[-1], 2)}


def main():
    ap = argparse.ArgumentParser(description="WAF AI analyst Phase 0 read-only baseline")
    ap.add_argument("--data-dir", default=os.environ.get("WAF_LOG_MIRROR_DATA_DIR", "/var/lib/waf-log-mirror"))
    ap.add_argument("--db", default="")
    ap.add_argument("--env-file", default=os.environ.get("WAF_LOG_MIRROR_ENV_FILE", "/etc/waf-log-mirror.env"))
    ap.add_argument("--windows", type=int, default=10)
    ap.add_argument("--focus", default="整体攻击态势、风险优先级与下一步处置建议")
    ap.add_argument("--live", action="store_true", help="also call the configured model (costs tokens)")
    ap.add_argument("--facts-dir", default="", help="optional directory for per-window fact snapshots")
    ap.add_argument("--out", default="", help="JSON output path; '-' prints to stdout")
    args = ap.parse_args()

    app = _load_app(args.data_dir, args.env_file)
    db_path = args.db or str(Path(args.data_dir) / "waf-log-mirror.db")
    conn = _connect_readonly(db_path)
    facts_dir = Path(args.facts_dir) if args.facts_dir else None
    if facts_dir:
        facts_dir.mkdir(parents=True, exist_ok=True)

    rows, build_ms, url_cov, seg_cov, fact_bytes, live_results = [], [], [], [], [], []
    cfg = None
    if args.live:
        cfg = app._ai_config(conn)
        if not cfg.get("enabled") or not cfg.get("configured"):
            raise SystemExit("AI is not enabled/configured; refusing --live")

    for day in _windows(max(1, args.windows)):
        qs = _qs_for(day)
        t0 = time.perf_counter()
        ctx = app._ai_context(conn, qs)
        elapsed = (time.perf_counter() - t0) * 1000.0
        facts = ctx.get("facts") or []
        detail = ctx.get("coverage_detail") or {}
        u = detail.get("url") or {}
        s = detail.get("host_segment") or {}
        fbytes = len(json.dumps(facts, ensure_ascii=False).encode("utf-8"))
        build_ms.append(elapsed)
        fact_bytes.append(fbytes)
        if u.get("coverage") is not None:
            url_cov.append(float(u.get("coverage")))
        if s.get("coverage") is not None:
            seg_cov.append(float(s.get("coverage")))
        legacy_msgs = _legacy_messages(_legacy_context(ctx), args.focus)
        grounded_msgs = app._ai_messages(ctx, args.focus)
        row = {
            "date": day.strftime("%Y-%m-%d"),
            "events": (ctx.get("kpi") or {}).get("events"),
            "facts": len(facts), "fact_bytes": fbytes, "build_ms": round(elapsed, 2),
            "coverage": ctx.get("coverage") or {}, "coverage_detail": detail,
            "url_raw_coverage": u.get("coverage"),
            "host_segment_coverage": s.get("coverage"),
            "freshness": ctx.get("freshness") or {},
            "prompt_chars": {"legacy": sum(len(m.get("content") or "") for m in legacy_msgs),
                              "grounded": sum(len(m.get("content") or "") for m in grounded_msgs)},
        }
        if facts_dir:
            (facts_dir / ("facts-%s.json" % day.strftime("%Y-%m-%d"))).write_text(
                json.dumps({"date": row["date"], "facts": facts, "coverage": row["coverage"],
                            "coverage_detail": detail, "freshness": row["freshness"]},
                           ensure_ascii=False, indent=2), encoding="utf-8")
        if args.live:
            for mode, msgs in (("legacy", legacy_msgs), ("grounded", grounded_msgs)):
                started = time.perf_counter()
                try:
                    content, _data = app._openai_chat(
                        cfg, msgs, max_tokens=cfg.get("max_tokens"),
                        temperature=cfg.get("temperature"),
                        timeout=cfg.get("timeout_seconds"))
                    latency = (time.perf_counter() - started) * 1000.0
                    raw_obj = app._extract_json_object(content)
                    normalized = app._normalize_report(
                        content, facts if mode == "grounded" else None,
                        grounded=(mode == "grounded"), freshness=ctx.get("freshness"))
                    score = _score(normalized if mode == "grounded" else (raw_obj or {}), facts, mode)
                    score["raw_json_valid"] = isinstance(raw_obj, dict)
                    score["json_valid"] = isinstance(raw_obj, dict)
                    score.update({"date": row["date"], "mode": mode,
                                  "latency_ms": round(latency, 2), "content_chars": len(content or "")})
                except Exception as exc:  # noqa: BLE001
                    score = {"date": row["date"], "mode": mode,
                             "error": "%s: %s" % (type(exc).__name__, exc)}
                live_results.append(score)
                time.sleep(0.6)
            time.sleep(0.4)
        rows.append(row)

    legacy_scores = [x for x in live_results if x.get("mode") == "legacy" and "error" not in x]
    grounded_scores = [x for x in live_results if x.get("mode") == "grounded" and "error" not in x]

    def live_summary(items):
        if not items:
            return {"calls": 0}
        return {
            "calls": len(items),
            "json_valid_rate": round(sum(1 for x in items if x.get("raw_json_valid", x.get("json_valid"))) / len(items), 3),
            "avg_latency_ms": round(sum(x.get("latency_ms", 0) for x in items) / len(items), 2),
            "avg_findings": round(sum(x.get("findings", 0) for x in items) / len(items), 2),
            "avg_citation_rate": round(sum(x.get("citation_rate", 0) for x in items) / len(items), 3),
            "unknown_refs": sum(x.get("unknown_refs", 0) for x in items),
            "metric_mismatch": sum(x.get("metric_mismatch", 0) for x in items),
        }

    report = {
        "generated_at": datetime.now(TZ).isoformat(timespec="seconds"),
        "phase": "Phase 0/1 baseline", "read_only": True,
        "data_dir": str(Path(args.data_dir)), "db": str(Path(db_path)),
        "windows": rows, "live": bool(args.live), "live_results": live_results,
        "summary": {
            "windows": len(rows), "build_ms": _summ(build_ms), "fact_bytes": _summ(fact_bytes),
            "url_raw_coverage": _summ(url_cov),
            "host_segment_coverage": _summ(seg_cov),
            "prompt_chars_legacy": _summ([r["prompt_chars"]["legacy"] for r in rows]),
            "prompt_chars_grounded": _summ([r["prompt_chars"]["grounded"] for r in rows]),
            "legacy": live_summary(legacy_scores), "grounded": live_summary(grounded_scores),
            "live_errors": len([x for x in live_results if "error" in x]),
        },
        "notes": ["URL 事实包含原始、模板和站点+首段路径三层；本报告分别统计原始 URL 与站点+首段覆盖率。",
                  "事实包构建为只读查询；--live 只调用模型接口，不写 ai_reports。"],
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out == "-":
        print(text)
    elif args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8")
        print("wrote %s" % args.out)
    else:
        print(text)
    conn.close()


if __name__ == "__main__":
    main()
