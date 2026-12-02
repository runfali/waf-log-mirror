# -*- coding: utf-8 -*-
"""Tests for Phase 2: URL templates, novelty/baseline gates, raw samples."""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_TEST_DATA = tempfile.mkdtemp(prefix="waf-ai-phase2-")
os.environ.setdefault("WAF_LOG_MIRROR_DATA_DIR", _TEST_DATA)
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-ai-phase2")
os.environ.setdefault("WAF_LOG_MIRROR_ENV_FILE", os.path.join(_TEST_DATA, "missing.env"))

import app  # noqa: E402
import store  # noqa: E402


class Phase2Test(unittest.TestCase):
    def setUp(self):
        self.conn = store.connect()
        store.init_db(self.conn)
        for table in ("events", "settings", "sync_state", "sync_runs", "ai_reports"):
            self.conn.execute("DELETE FROM " + table)
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def event(self, eid, ts, **kw):
        row = {
            "event_id": eid, "created_at": ts, "host": "a.example",
            "src_ip": "1.1.1.1", "attack_type": 0, "risk_level": 2,
            "action": 0, "rule_id": "r1", "policy_name": "p",
            "url_path": "/x", "method": "GET", "status_code": 200,
            "payload": "p", "req_body": "q", "rsp_body": "r",
        }
        row.update(kw)
        self.conn.execute(
            "INSERT OR REPLACE INTO events(event_id,created_at,host,src_ip,attack_type,"
            "risk_level,action,rule_id,policy_name,url_path,method,status_code,payload,"
            "req_body,rsp_body) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (row["event_id"], row["created_at"], row["host"], row["src_ip"],
             row["attack_type"], row["risk_level"], row["action"], row["rule_id"],
             row["policy_name"], row["url_path"], row["method"], row["status_code"],
             row["payload"], row["req_body"], row["rsp_body"]),
        )

    def test_url_template_groups_ids_and_improves_coverage(self):
        self.assertEqual(app._url_template("/user/12345/profile"), "/user/{id}/profile")
        self.assertEqual(app._url_template("/order/550e8400-e29b-41d4-a716-446655440000"),
                         "/order/{id}")
        now = int(time.time())
        for i in range(13):
            self.event("u%d" % i, now - 100 - i, url_path="/user/%d/profile" % i)
        self.conn.commit()
        ctx = app._ai_context(self.conn, {"range": ["24h"]})
        facts = {f["label"]: f for f in ctx["facts"]}
        raw = facts["URL 原始 Top12"]
        tpl = facts["URL 模板 Top12（数字/UUID 归一）"]
        self.assertEqual(raw["unique"], 13)
        self.assertEqual(tpl["unique"], 1)
        self.assertGreater(tpl["coverage"], raw["coverage"])
        self.assertIn("url_template", ctx["coverage"])
        self.assertEqual(ctx["coverage"]["url_template"], 1.0)
        self.assertEqual(tpl["value"][0]["name"], "a.example/user/{id}/profile")

    def test_host_segment_aggregates_module_level_first_segment(self):
        self.assertEqual(app._url_first_segment("/user/123/profile"), "user")
        self.assertEqual(app._url_first_segment("/550e8400-e29b-41d4-a716-446655440000/x"), "{id}")
        self.assertEqual(app._url_first_segment("/123/x"), "{id}")
        self.assertEqual(app._url_first_segment("/"), "/")
        now = int(time.time())
        for i in range(10):
            self.event("seg-user-%d" % i, now - 100 - i, url_path="/user/%d/profile" % i)
        for i in range(3):
            self.event("seg-order-%d" % i, now - 200 - i,
                       url_path="/order/550e8400-e29b-41d4-a716-44665544000%d" % i)
        for i in range(2):
            self.event("seg-id-%d" % i, now - 300 - i, url_path="/%d/x" % (100 + i))
        self.event("seg-root", now - 400, url_path="/")
        self.conn.commit()
        ctx = app._ai_context(self.conn, {"range": ["24h"]})
        facts = {f["label"]: f for f in ctx["facts"]}
        seg = facts["站点+首段路径 Top20（数字/UUID 归一）"]
        self.assertIn("模块级", seg["note"])
        self.assertEqual(seg["unique"], 4)
        self.assertEqual(seg["coverage"], 1.0)
        self.assertEqual(seg["other"], 0)
        self.assertEqual(ctx["coverage"]["host_segment"], 1.0)
        self.assertEqual(ctx["coverage_detail"]["host_segment"]["n"], 16)
        names = {x["name"]: x["n"] for x in seg["value"]}
        self.assertEqual(names["a.example/user"], 10)
        self.assertEqual(names["a.example/order"], 3)
        self.assertEqual(names["a.example/{id}"], 2)
        self.assertEqual(names["a.example/"], 1)

    def test_baseline_requires_same_source_and_coverage(self):
        now = int(time.time())
        self.conn.execute("INSERT INTO settings(key,value,updated_at) VALUES('source_fingerprint','fp',?)", (now,))
        self.conn.execute("INSERT INTO sync_state(key,value) VALUES('source_fp','fp')")
        self.conn.execute(
            "INSERT INTO sync_runs(started_at,finished_at,status,rows,max_ts,source_fp) "
            "VALUES(?,?,'success',241,?,'fp')", (now - 120, now - 60, now))
        # Events before both the previous-day and previous-7-day starts prove coverage.
        self.event("seed", now - 2 * 86400 - 60, src_ip="0.0.0.0", url_path="/seed")
        self.event("novseed", now - 8 * 86400 + 60, src_ip="0.0.0.1", url_path="/novseed")
        for i in range(120):
            self.event("c%d" % i, now - 200 - i, src_ip="2.2.2.%d" % i,
                       url_path="/user/%d/profile" % i)
        for i in range(120):
            self.event("p%d" % i, now - 86400 - 200 - i, src_ip="1.1.1.%d" % i,
                       url_path="/old/%d" % i)
        self.conn.commit()
        pack = app._build_fact_pack(self.conn, {"range": ["24h"]})
        self.assertTrue(pack["baseline"]["available"], pack["baseline"])
        labels = {f["label"]: f for f in pack["facts"]}
        self.assertIn("事件数环比", labels)
        self.assertAlmostEqual(labels["事件数环比"]["value"], 0.0, places=2)
        self.assertTrue(pack["novelty"]["available"], pack["novelty"])
        self.assertIn("新增来源 IP（前 7 天未出现）", labels)

    def test_novelty_is_disabled_without_prior_coverage(self):
        now = int(time.time())
        self.conn.execute("INSERT INTO settings(key,value,updated_at) VALUES('source_fingerprint','fp',?)", (now,))
        self.conn.execute("INSERT INTO sync_state(key,value) VALUES('source_fp','fp')")
        self.conn.execute(
            "INSERT INTO sync_runs(started_at,finished_at,status,rows,source_fp) "
            "VALUES(?,?,'success',1,'fp')", (now - 60, now))
        for i in range(3):
            self.event("n%d" % i, now - 10 - i)
        self.conn.commit()
        pack = app._build_fact_pack(self.conn, {"range": ["24h"]})
        self.assertFalse(pack["novelty"]["available"])
        labels = {f["label"]: f for f in pack["facts"]}
        self.assertEqual(labels["基线状态"]["value"], "不可用")
        self.assertIn("当前窗口开始前的 7 天", labels["新增实体不可用原因"]["value"])

    def test_raw_sample_setting_is_opt_in_by_default(self):
        self.assertFalse(app._ai_config(self.conn)["send_raw_samples"])
        self.assertFalse(app._public_settings(self.conn)["ai"]["send_raw_samples"])
        self.conn.execute("INSERT INTO settings(key,value,updated_at) VALUES('ai_send_raw_samples','1',?)",
                          (int(time.time()),))
        self.conn.commit()
        self.assertTrue(app._ai_config(self.conn)["send_raw_samples"])
        self.assertTrue(app._public_settings(self.conn)["ai"]["send_raw_samples"])

    def test_raw_samples_are_opt_in_sanitized_and_bounded(self):
        now = int(time.time())
        self.event("raw1", now - 10, src_ip="3.3.3.3", rule_id="sqli", risk_level=3,
                   payload="Authorization: Bearer supersecret\npassword=hunter2 a@b.com",
                   req_body="token=abc123&x=1", rsp_body="Set-Cookie: sid=xyz")
        self.conn.commit()
        off = app._ai_context(self.conn, {"range": ["24h"]})
        self.assertNotIn("raw_samples", off)
        self.assertNotIn("raw_samples", app._ai_messages(off, "")[1]["content"])
        on = app._ai_context(self.conn, {"range": ["24h"]}, include_raw=True)
        samples = on["raw_samples"]
        self.assertEqual(len(samples), 1)
        blob = json.dumps(samples, ensure_ascii=False)
        self.assertNotIn("supersecret", blob)
        self.assertNotIn("hunter2", blob)
        self.assertNotIn("a@b.com", blob)
        self.assertNotIn("xyz", blob)
        self.assertIn("[redacted]", blob)
        self.assertLessEqual(len(blob.encode("utf-8")), 20000)
        self.assertLessEqual(len(json.dumps(samples[0], ensure_ascii=False).encode("utf-8")), 3200)
        self.assertIn('"raw_samples"', app._ai_messages(on, "")[1]["content"])

    def test_template_coverage_triggers_url_scope_caveat(self):
        facts = [
            {"id": "F01", "label": "URL 模板 Top12", "dimension": "url_template",
             "coverage": 0.25, "sample_size": 100, "value": []},
        ]
        report = {
            "summary": "测试", "summary_evidence": ["F01"],
            "findings": [{"title": "URL 探测", "detail": "已展示的模板", "kind": "fact",
                          "evidence": "覆盖不足", "evidence_ids": ["F01"]}],
            "recommendations": [], "caveats": [],
        }
        out = app._validate_report(report, facts)
        self.assertEqual(out["_validator"]["scope_limited"], 1)
        self.assertTrue(any("URL TopN 覆盖率" in c["text"] for c in out["caveats"]))

    def test_host_segment_high_coverage_has_no_url_scope_caveat(self):
        facts = [
            {"id": "F01", "label": "站点+首段路径 Top20", "dimension": "host_segment",
             "coverage": 0.75, "sample_size": 1000, "value": []},
        ]
        report = {
            "summary": "模块级", "summary_evidence": ["F01"],
            "findings": [{"title": "模块", "detail": "已展示模块", "kind": "fact",
                          "evidence": "覆盖 75%", "evidence_ids": ["F01"]}],
            "recommendations": [], "caveats": [],
        }
        out = app._validate_report(report, facts)
        self.assertEqual(out["_validator"]["scope_limited"], 0)
        self.assertFalse(any("URL TopN 覆盖率" in c["text"] for c in out["caveats"]))

    def test_host_segment_claim_cannot_cover_all_urls(self):
        facts = [
            {"id": "F01", "label": "站点+首段路径 Top20", "dimension": "host_segment",
             "coverage": 0.75, "sample_size": 1000, "value": []},
        ]
        report = {
            "summary": "模块级", "summary_evidence": ["F01"],
            "findings": [{"title": "模块", "detail": "这些模块覆盖全部 URL", "kind": "fact",
                          "evidence": "覆盖 75%", "evidence_ids": ["F01"]}],
            "recommendations": [], "caveats": [],
        }
        out = app._validate_report(report, facts)
        self.assertEqual(out["_validator"]["scope_limited"], 1)
        self.assertTrue(any("模块级聚合" in c["text"] for c in out["caveats"]))


if __name__ == "__main__":
    unittest.main()
