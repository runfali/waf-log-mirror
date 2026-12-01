# -*- coding: utf-8 -*-
"""Tests for the grounded AI fact pack (Phase 1)."""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_TEST_DATA = tempfile.mkdtemp(prefix="waf-ai-facts-")
os.environ.setdefault("WAF_LOG_MIRROR_DATA_DIR", _TEST_DATA)
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-ai-facts")
os.environ.setdefault("WAF_LOG_MIRROR_ENV_FILE", os.path.join(_TEST_DATA, "missing.env"))

import app  # noqa: E402
import store  # noqa: E402


class FactPackTest(unittest.TestCase):
    def setUp(self):
        self.conn = store.connect()
        store.init_db(self.conn)
        self.conn.execute("DELETE FROM events")
        self.conn.execute("DELETE FROM settings")
        self.conn.commit()
        now = int(time.time())
        rows = [
            ("e1", now - 100, "a.example", "1.1.1.1", 0, 3, 0, "m_sqli", "p", "/x", "GET", 200),
            ("e2", now - 200, "a.example", "1.1.1.2", 1, 3, 1, "m_xss", "p", "/x", "GET", 403),
            ("e3", now - 300, "b.example", "1.1.1.1", 21, 2, 0, "m_scan", "p", "/y", "POST", 302),
            ("e4", now - 400, "b.example", None, 0, 1, None, "m_sqli", "p", "/z", "GET", 0),
        ]
        self.conn.executemany(
            "INSERT INTO events(event_id,created_at,host,src_ip,attack_type,risk_level,action,"
            "rule_id,policy_name,url_path,method,status_code) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def test_kpis_and_coverage_are_exact(self):
        ctx = app._ai_context(self.conn, {"range": ["24h"]})
        facts = {f["id"]: f for f in ctx["facts"]}
        self.assertEqual(facts["F01"]["value"], 4)
        self.assertEqual(facts["F06"]["value"], 2)          # high risk
        self.assertEqual(facts["F08"]["value"], 1)          # blocked
        self.assertEqual(facts["F09"]["value"], 2)          # allowed
        self.assertEqual(facts["F10"]["value"], 1)          # unknown action
        self.assertEqual(facts["F11"]["value"], 25.0)       # block rate
        self.assertEqual(ctx["coverage"]["src_ip"], 0.75)   # 3 of 4 have an IP
        self.assertEqual(ctx["coverage"]["url"], 1.0)

    def test_action_and_status_distributions_are_complete(self):
        ctx = app._ai_context(self.conn, {"range": ["24h"]})
        action = next(f for f in ctx["facts"] if f["label"].startswith("动作全分布"))
        self.assertEqual(action["value"]["blocked"], 1)
        self.assertEqual(action["value"]["allowed"], 2)
        self.assertEqual(action["value"]["unknown"], 1)
        status = next(f for f in ctx["facts"] if f["label"].startswith("下游状态码"))
        names = {x["name"] for x in status["value"]}
        self.assertTrue({"2xx", "3xx", "4xx", "0"} <= names)

    def test_topn_has_other_null_and_coverage(self):
        ctx = app._ai_context(self.conn, {"range": ["24h"]})
        top = next(f for f in ctx["facts"] if f["dimension"] == "src_ip" and f["source"] == "topn")
        self.assertEqual(top["n"], 3)
        self.assertEqual(top["null_count"], 1)
        self.assertEqual(top["other"], 0)
        self.assertEqual(top["coverage"], 0.75)
        self.assertGreaterEqual(top["unique"], 2)
        detail = ctx["coverage_detail"]["src_ip"]
        self.assertEqual(detail["n"], 3)
        self.assertEqual(detail["denominator"], 4)
        self.assertEqual(detail["coverage"], 0.75)

    def test_messages_use_facts_not_old_top_lists(self):
        ctx = app._ai_context(self.conn, {"range": ["24h"]})
        messages = app._ai_messages(ctx, "优先看高危来源")
        user = messages[1]["content"]
        self.assertIn("facts", user)
        self.assertIn("F01", user)
        self.assertNotIn("\"sources\"", user)
        self.assertIn("summary_evidence", messages[0]["content"])

    def test_meta_fit_keeps_size_bounded(self):
        facts = []
        for i in range(1, 41):
            facts.append({"id": "F%02d" % i, "label": "测试事实" * 8, "value": i,
                          "unit": "条", "dimension": "all", "coverage": 1.0, "sample_size": 100})
        meta = {"model": "m", "coverage": {}, "_all_facts": facts}
        out = app._fit_meta(meta)
        self.assertLessEqual(len(json.dumps({k: v for k, v in out.items() if k != "_all_facts"},
                                            ensure_ascii=False).encode("utf-8")), 8000)
        self.assertTrue(out["facts"])


if __name__ == "__main__":
    unittest.main()
