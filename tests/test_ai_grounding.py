# -*- coding: utf-8 -*-
"""Tests for the grounded report validator and legacy compatibility."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
_TEST_DATA = tempfile.mkdtemp(prefix="waf-ai-ground-")
os.environ.setdefault("WAF_LOG_MIRROR_DATA_DIR", _TEST_DATA)
os.environ.setdefault("SECRET_KEY", "test-secret-key-for-ai-ground")
os.environ.setdefault("WAF_LOG_MIRROR_ENV_FILE", os.path.join(_TEST_DATA, "missing.env"))

import app  # noqa: E402


FACTS = [
    {"id": "F01", "label": "事件总数", "value": 100, "unit": "条", "dimension": "all",
     "coverage": 1.0, "sample_size": 100, "n": 100, "denominator": 100},
    {"id": "F02", "label": "攻击类型 Top12", "value": [{"name": "扫描探测", "n": 62}],
     "unit": "条", "dimension": "attack_type", "coverage": 1.0, "sample_size": 100,
     "n": 100, "denominator": 100},
    {"id": "F03", "label": "URL Top12", "value": [{"name": "/a", "n": 24}],
     "unit": "条", "dimension": "url", "coverage": 0.24, "sample_size": 100,
     "n": 24, "denominator": 100, "other": 76},
    {"id": "F04", "label": "高危事件数", "value": 10, "unit": "条", "dimension": "risk",
     "coverage": 1.0, "sample_size": 100, "n": 10, "denominator": 100},
]


class ValidatorTest(unittest.TestCase):
    def test_unknown_ids_are_removed_and_empty_findings_dropped(self):
        report = {
            "summary": "摘要", "summary_evidence": ["F01", "F99"],
            "findings": [
                {"title": "有合法证据", "detail": "扫描探测 62 条", "evidence_ids": ["F02", "F99"]},
                {"title": "只有非法证据", "detail": "x", "evidence_ids": ["F99"]},
            ],
            "recommendations": [{"priority": "P1", "action": "核查", "evidence": ["F99"]}],
        }
        out = app._validate_report(report, FACTS)
        self.assertEqual([f["title"] for f in out["findings"]], ["有合法证据"])
        self.assertEqual(out["findings"][0]["evidence_ids"], ["F02"])
        self.assertEqual(out["findings"][0]["scope"], ["attack_type"])
        self.assertEqual(out["recommendations"], [])
        self.assertGreaterEqual(out["_validator"]["unknown_evidence"], 2)
        self.assertTrue(any("不存在的证据编号" in c["text"] for c in out["caveats"]))
        self.assertEqual(out["_validator"]["ungrounded_recommendations"], 1)

    def test_metric_mismatch_downgrades_to_inference(self):
        report = {"summary": "x", "findings": [{
            "title": "高危数", "detail": "高危 99 条", "kind": "fact",
            "evidence_ids": ["F04"], "metrics": [{"fact_id": "F04", "value": 99}],
        }]}
        out = app._validate_report(report, FACTS)
        self.assertEqual(out["findings"][0]["kind"], "inference")
        self.assertEqual(out["findings"][0]["metrics"], [])
        self.assertGreaterEqual(out["_validator"]["metric_mismatch"], 1)
        self.assertTrue(any("指标与事实清单不一致" in c["text"] for c in out["caveats"]))

    def test_list_metric_is_unsupported_not_mismatch(self):
        report = {"summary": "x", "findings": [{
            "title": "扫描类型", "detail": "扫描探测 62 条", "evidence_ids": ["F02"],
            "metrics": [{"fact_id": "F02", "value": 62}],
        }]}
        out = app._validate_report(report, FACTS)
        self.assertEqual(out["findings"][0]["kind"], "inference")
        self.assertEqual(out["findings"][0]["metrics"], [])
        self.assertEqual(out["_validator"]["metric_unsupported"], 1)
        self.assertEqual(out["_validator"]["metric_mismatch"], 0)
        self.assertTrue(any("列表事实" in c["text"] for c in out["caveats"]))

    def test_matching_metric_can_be_fact_and_strength_high(self):
        report = {"summary": "x", "findings": [{
            "title": "高危数", "detail": "高危 10 条", "kind": "fact",
            "evidence_ids": ["F04"], "metrics": [{"fact_id": "F04", "value": 10}],
        }]}
        out = app._validate_report(report, FACTS)
        self.assertEqual(out["findings"][0]["kind"], "fact")
        self.assertEqual(out["findings"][0]["evidence_strength"], "high")

    def test_url_low_coverage_adds_caveat_and_limits_scope(self):
        report = {"summary": "x", "findings": [{
            "title": "URL 风险", "detail": "URL /a 很可疑", "evidence_ids": ["F03"],
        }]}
        out = app._validate_report(report, FACTS)
        self.assertIn("url", out["findings"][0]["scope"])
        self.assertTrue(any("URL TopN 覆盖率" in c["text"] for c in out["caveats"]))
        self.assertGreaterEqual(out["_validator"]["scope_limited"], 1)

    def test_outcome_claim_is_downgraded_without_outcome_fact(self):
        report = {"summary": "x", "findings": [{
            "title": "已入侵", "detail": "攻击成功，业务失陷", "evidence_ids": ["F01"],
        }]}
        out = app._validate_report(report, FACTS)
        self.assertEqual(out["findings"][0]["kind"], "inference")
        self.assertTrue(any("不能确认攻击成功" in c["text"] for c in out["caveats"]))

    def test_empty_findings_get_system_finding(self):
        out = app._validate_report({"summary": "x", "findings": []}, FACTS)
        self.assertEqual(out["findings"][0]["title"], "数据不足，未形成有证据的发现")
        self.assertEqual(out["findings"][0]["kind"], "inference")

    def test_invalid_json_in_grounded_mode_does_not_expose_raw_text(self):
        out = app._normalize_report("not json at all", FACTS, grounded=True)
        self.assertNotIn("raw_text", out)
        self.assertEqual(out["findings"], [])
        self.assertTrue(out["caveats"])

    def test_legacy_mode_keeps_raw_text(self):
        out = app._normalize_report("not json", None, grounded=False)
        self.assertIn("raw_text", out)

    def test_old_report_with_string_evidence_is_readable(self):
        class Row(dict):
            pass
        row = Row(id=1, created_at=1, range_key="24h", range_label="最近 24 小时", model="m",
                  report_json=json.dumps({"summary": "旧", "findings": [{"title": "旧发现", "evidence": "旧证据"}]}),
                  meta_json="{}")
        pub = app._public_report(row)
        self.assertEqual(pub["report"]["findings"][0]["evidence"], "旧证据")
        self.assertNotIn("evidence_ids", pub["report"]["findings"][0])


if __name__ == "__main__":
    unittest.main()
