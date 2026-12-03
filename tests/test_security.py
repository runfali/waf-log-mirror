# -*- coding: utf-8 -*-
"""Security regression tests for the local mirror.

Run from the repository root:
    python -m unittest discover -s tests -v
"""
import csv
import hashlib
import hmac
import io
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# config/store read this at import time; never touch the real data directory.
_TEST_DATA = tempfile.mkdtemp(prefix="waf-log-mirror-tests-")
os.environ["WAF_LOG_MIRROR_DATA_DIR"] = _TEST_DATA
os.environ["SECRET_KEY"] = "test-secret-key-for-regressions"
os.environ["WAF_LOG_MIRROR_ENV_FILE"] = os.path.join(_TEST_DATA, "missing.env")

import app  # noqa: E402
import config  # noqa: E402
import crypto  # noqa: E402
import source  # noqa: E402
import store  # noqa: E402
import sync  # noqa: E402


class CryptoTest(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        token = crypto.encrypt("ssh-secret-密码")
        self.assertNotIn("ssh-secret", token)
        self.assertEqual(crypto.decrypt(token), "ssh-secret-密码")
        with self.assertRaises(ValueError):
            crypto.decrypt(token[:-2] + ("AA" if token[-2:] != "AA" else "BB"))

    def test_legacy_context_still_decrypts(self):
        raw = "legacy-key".encode("utf-8")
        nonce = os.urandom(crypto._NONCE_LEN)
        stream = crypto._keystream(crypto._subkey(b"enc", crypto._LEGACY_CONTEXT), nonce, len(raw))
        cipher = bytes(a ^ b for a, b in zip(raw, stream))
        tag = hmac.new(crypto._subkey(b"mac", crypto._LEGACY_CONTEXT), nonce + cipher,
                       hashlib.sha256).digest()
        token = "v1:" + __import__("base64").urlsafe_b64encode(nonce + cipher + tag).decode("ascii")
        self.assertEqual(crypto.decrypt(token), "legacy-key")


class SourceCredentialTest(unittest.TestCase):
    def test_broken_envelope_is_reported_and_not_shown_as_set(self):
        cfg = source.from_settings({
            "source_mode": "ssh_docker",
            "source_auth": "key",
            "source_ssh_key_enc": "v1:not-a-valid-envelope",
        })
        self.assertIn("私钥", cfg["credential_error"])
        public = source.public(cfg)
        self.assertFalse(public["ssh_key_set"])
        self.assertIn("私钥", public["credential_error"])

    def test_valid_pasted_key_is_set_and_hidden(self):
        encrypted = crypto.encrypt("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
        cfg = source.from_settings({
            "source_mode": "ssh_docker",
            "source_auth": "key",
            "source_ssh_key_enc": encrypted,
        })
        public = source.public(cfg)
        self.assertTrue(public["ssh_key_set"])
        self.assertTrue(public["ssh_key_pasted"])
        self.assertEqual(public["ssh_key"], "")

    def test_validate_rejects_bad_psql_and_long_password(self):
        base = {
            "mode": "ssh_psql", "ssh_host": "10.0.0.1", "ssh_user": "root",
            "auth": "password", "ssh_password": "x" * 501,
            "db_user": "u", "db_name": "d", "psql_path": "/tmp/evil",
            "db_port": 0, "initial_days": 30, "timeout": 120,
        }
        errors = source.validate(base)
        self.assertTrue(any("过长" in e for e in errors))
        self.assertTrue(any("psql" in e for e in errors))

    def test_key_mode_requires_key(self):
        errors = source.validate({
            "mode": "ssh_psql", "ssh_host": "10.0.0.1", "ssh_user": "root",
            "auth": "key", "db_user": "u", "db_name": "d",
            "psql_path": "psql", "db_port": 0, "initial_days": 30, "timeout": 120,
        })
        self.assertTrue(any("私钥" in e for e in errors))

    def test_select_sql_uses_id_cursor_and_raw_rows(self):
        schema = {
            "columns": {
                "basic": {"id": {}, "created_at": {}, "url_path": {}},
                "detail": {"event_id": {}, "req_body": {}},
            },
            "tables": {"basic": True, "detail": True},
        }
        sql = source.select_sql(schema, 123, 50)
        self.assertIn("b.id > 123", sql)
        self.assertIn("ORDER BY b.id LIMIT 50", sql)
        self.assertIn("b.id AS source_id", sql)
        self.assertIn("row_to_json(b)::text AS basic_json", sql)
        self.assertIn("row_to_json(d)::text AS detail_json", sql)
        self.assertNotIn("left(", sql)

    def test_select_sql_requires_id(self):
        with self.assertRaises(source.SourceError):
            source.select_sql({"columns": {"basic": {"created_at": {}}}, "tables": {}}, 0)

    def test_sync_row_parses_raw_json(self):
        values = [
            "42", "evt-1", "1700000000", "example.com", "1.2.3.4", "CN", "GD", "SZ",
            "ASN", "0", "3", "1", "r-1", "policy", "/a", "ja4", "GET", "200", "q=1",
            "payload", "req", "req-header", "loc", "decode", "rsp-header", "rsp",
            '{"id":42}', '{"event_id":"evt-1"}',
        ]
        row = sync._row(values)
        self.assertEqual(row[0], 42)
        self.assertEqual(row[1], "evt-1")
        self.assertEqual(row[2], 1700000000)
        self.assertEqual(row[26], '{"id":42}')
        self.assertEqual(row[27], '{"event_id":"evt-1"}')
        missing = sync._row(values[:26] + ["", ""])
        self.assertIsNone(missing[26])
        self.assertIsNone(missing[27])

    def test_init_db_adds_raw_columns_and_source_id_index(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        store.init_db(conn)
        event_cols = {r["name"] for r in conn.execute("PRAGMA table_info(events)")}
        run_cols = {r["name"] for r in conn.execute("PRAGMA table_info(sync_runs)")}
        indexes = {r["name"] for r in conn.execute("PRAGMA index_list(events)")}
        self.assertTrue({"source_id", "basic_json", "detail_json"} <= event_cols)
        self.assertIn("max_source_id", run_cols)
        self.assertIn("idx_events_source_id", indexes)

    def test_prune_key_files_keeps_referenced_key(self):
        folder = Path(config.DATA_DIR) / "ssh-keys"
        folder.mkdir(parents=True, exist_ok=True)
        keep = folder / "keep.key"
        orphan = folder / "orphan.key"
        tmp = folder / "orphan.tmp"
        note = folder / "note.txt"
        for p in (keep, orphan, tmp, note):
            p.write_text("x", encoding="utf-8")
            old = time.time() - 7200
            os.utime(p, (old, old))
        removed = source.prune_key_files(str(keep), min_age_seconds=0)
        self.assertEqual(removed, 2)
        self.assertTrue(keep.exists())
        self.assertFalse(orphan.exists())
        self.assertFalse(tmp.exists())
        self.assertTrue(note.exists())


class SyncCursorTest(unittest.TestCase):
    def test_transient_ssh_errors_are_classified(self):
        self.assertTrue(sync._is_transient_ssh(source.SourceError(
            "没有返回 CSV 表头：kex_exchange_identification: Connection closed by remote host")))
        self.assertFalse(sync._is_transient_ssh(source.SourceError("缺少时间字段")))

    def test_pull_batches_advances_state_to_target(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        store.init_db(conn)
        run_id = conn.execute(
            "INSERT INTO sync_runs(started_at,status) VALUES(?, 'running')", (1,)
        ).lastrowid
        calls = []

        def fake_pull(conn, cfg, schema, cursor):
            calls.append(cursor)
            rows = min(sync.BATCH_SIZE, 1200 - cursor)
            new_cursor = cursor + rows
            return rows, 1700000000 + new_cursor, new_cursor

        original = sync.pull
        sync.pull = fake_pull
        try:
            rows, max_ts, max_id, _ = sync._pull_batches(
                conn, {}, {"columns": {}}, 0, target=1200, max_batches=20, run_id=run_id)
        finally:
            sync.pull = original
        self.assertEqual(rows, 1200)
        self.assertEqual(max_id, 1200)
        self.assertEqual(max_ts, 1700001200)
        self.assertEqual(calls, [0, 1000])
        self.assertEqual(store.get_state(conn, "last_source_id"), "1200")
        progress = conn.execute("SELECT rows,max_source_id FROM sync_runs WHERE id=?", (run_id,)).fetchone()
        self.assertEqual(progress["rows"], 1200)
        self.assertEqual(progress["max_source_id"], 1200)
        conn.close()


class HttpPolicyTest(unittest.TestCase):
    def test_base_url_rejects_userinfo_metadata_and_private(self):
        self.assertFalse(app._valid_base_url("https://user:pass@api.example.com/v1"))
        self.assertFalse(app._valid_base_url("http://169.254.169.254/latest"))
        self.assertFalse(app._valid_base_url("http://localhost:8080/v1"))
        self.assertFalse(app._valid_base_url("http://10.0.0.1/v1"))
        self.assertTrue(app._valid_base_url("https://api.openai.com/v1"))
        self.assertFalse(app._valid_base_url("https://api.openai.com:99999/v1"))
        old = config.AI_ALLOW_PRIVATE_NETWORKS
        config.AI_ALLOW_PRIVATE_NETWORKS = True
        try:
            self.assertFalse(app._valid_base_url("http://169.254.169.254/latest"))
            self.assertTrue(app._valid_base_url("http://127.0.0.1:8080/v1"))
        finally:
            config.AI_ALLOW_PRIVATE_NETWORKS = old

    def test_legacy_ai_key_is_migrated_and_cleared(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        store.init_db(conn)
        store.set_setting(conn, "ai_api_key", "legacy-plain-key")
        app._migrate_ai_key(conn)
        self.assertEqual(store.get_setting(conn, "ai_api_key"), "")
        self.assertEqual(crypto.decrypt(store.get_setting(conn, "ai_api_key_enc")),
                         "legacy-plain-key")
        conn.close()

    def test_openai_chat_does_not_follow_redirect(self):
        class RedirectHandler(BaseHTTPRequestHandler):
            leaked = False

            def do_POST(self):
                if self.path.endswith("/chat/completions"):
                    self.send_response(302)
                    self.send_header("Location", "/leak")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    RedirectHandler.leaked = True
                    self.send_response(200)
                    self.end_headers()

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        old = config.AI_ALLOW_PRIVATE_NETWORKS
        config.AI_ALLOW_PRIVATE_NETWORKS = True
        try:
            cfg = {
                "base_url": "http://127.0.0.1:%d/v1" % server.server_address[1],
                "model": "m", "api_key": "k", "temperature": 0, "max_tokens": 16,
            }
            with self.assertRaises(RuntimeError) as ctx:
                app._openai_chat(cfg, [{"role": "user", "content": "hi"}])
            self.assertIn("HTTP 302", str(ctx.exception))
            self.assertFalse(RedirectHandler.leaked)
        finally:
            config.AI_ALLOW_PRIVATE_NETWORKS = old
            server.shutdown()
            server.server_close()

    def test_ai_config_limits_and_defaults(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            store.init_db(conn)
            store.set_setting(conn, "ai_max_tokens", "999999")
            store.set_setting(conn, "ai_timeout_seconds", "1")
            store.set_setting(conn, "ai_reasoning_effort", "bogus")
            cfg = app._ai_config(conn)
            self.assertEqual(cfg["max_tokens"], config.AI_MAX_TOKENS)
            self.assertEqual(cfg["timeout_seconds"], config.AI_MIN_TIMEOUT_SECONDS)
            self.assertEqual(cfg["reasoning_effort"], config.AI_DEFAULT_REASONING_EFFORT)
            store.set_setting(conn, "ai_max_tokens", "100")
            store.set_setting(conn, "ai_timeout_seconds", "999999")
            store.set_setting(conn, "ai_reasoning_effort", "high")
            cfg = app._ai_config(conn)
            self.assertEqual(cfg["max_tokens"], 100)
            self.assertEqual(cfg["timeout_seconds"], config.AI_MAX_TIMEOUT_SECONDS)
            self.assertEqual(cfg["reasoning_effort"], "high")
        finally:
            conn.close()

    def test_ai_defaults_migration_is_one_time(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            store.init_db(conn)
            store.ensure_settings(conn, app.SETTINGS_DEFAULTS)
            store.set_setting(conn, "ai_max_tokens", "2048")
            app._migrate_ai_defaults(conn)
            self.assertEqual(store.get_setting(conn, "ai_max_tokens"),
                             str(config.AI_DEFAULT_MAX_TOKENS))
            store.set_setting(conn, "ai_max_tokens", "2048")
            app._migrate_ai_defaults(conn)
            self.assertEqual(store.get_setting(conn, "ai_max_tokens"), "2048")
        finally:
            conn.close()

    def test_openai_chat_sends_reasoning_and_max_tokens(self):
        class CaptureHandler(BaseHTTPRequestHandler):
            payload = None

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                CaptureHandler.payload = json.loads(self.rfile.read(length).decode("utf-8"))
                body = json.dumps({
                    "choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}]
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), CaptureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        old = config.AI_ALLOW_PRIVATE_NETWORKS
        config.AI_ALLOW_PRIVATE_NETWORKS = True
        try:
            cfg = {
                "base_url": "http://127.0.0.1:%d/v1" % server.server_address[1],
                "model": "m", "api_key": "k", "temperature": 0,
                "max_tokens": 16384, "reasoning_effort": "high", "timeout_seconds": 120,
            }
            content, _ = app._openai_chat(cfg, [{"role": "user", "content": "hi"}])
            self.assertEqual(content, "OK")
            self.assertEqual(CaptureHandler.payload["max_tokens"], 16384)
            self.assertEqual(CaptureHandler.payload["reasoning_effort"], "high")
        finally:
            config.AI_ALLOW_PRIVATE_NETWORKS = old
            server.shutdown()
            server.server_close()

    def test_ai_credentials_require_new_key_for_new_base_url(self):
        conn = app.connect()
        try:
            store.init_db(conn)
            store.set_setting(conn, "ai_base_url", "https://a.example.com/v1")
            store.set_setting(conn, "ai_model", "m")
            store.set_setting(conn, "ai_api_key_enc", crypto.encrypt("saved-key"))
        finally:
            conn.close()
        handler = app.Handler.__new__(app.Handler)
        with self.assertRaises(ValueError):
            handler._ai_credentials({"base_url": "https://b.example.com/v1"})
        cfg = handler._ai_credentials({"base_url": "https://a.example.com/v1"})
        self.assertEqual(cfg["api_key"], "saved-key")


class AiHistoryTest(unittest.TestCase):
    def _conn(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        store.init_db(conn)
        return conn

    def test_report_cards_carry_time_focus_and_counts(self):
        conn = self._conn()
        try:
            report = {
                "summary": "测试摘要",
                "findings": [{"title": "发现一"}, {"title": "发现二"}],
                "recommendations": [{"priority": "P1", "action": "处置"}],
                "caveats": ["边界一", "边界二"],
            }
            meta = {"focus": "关注高危来源", "events": 123, "latency_ms": 456}
            conn.execute(
                "INSERT INTO ai_reports(created_at,range_key,range_label,model,report_json,meta_json) "
                "VALUES(?,?,?,?,?,?)",
                (1700000000, "7d", "最近 7 天", "test-model",
                 json.dumps(report, ensure_ascii=False), json.dumps(meta, ensure_ascii=False)),
            )
            conn.commit()
            cards = app._ai_report_cards(conn)
            self.assertEqual(len(cards), 1)
            card = cards[0]
            self.assertEqual(card["created_at"], 1700000000)
            self.assertEqual(card["range_label"], "最近 7 天")
            self.assertEqual(card["summary"], "测试摘要")
            self.assertEqual(card["findings"], 2)
            self.assertEqual(card["recommendations"], 1)
            self.assertEqual(card["caveats"], 2)
            self.assertEqual(card["focus"], "关注高危来源")
            self.assertEqual(card["events"], 123)
            self.assertEqual(card["latency_ms"], 456)
        finally:
            conn.close()

    def test_state_snapshot_reports_running_and_elapsed(self):
        old = dict(app.AI_STATE)
        try:
            app._ai_state_set(running=True, started_at=int(time.time()) - 3,
                              finished_at=0, range_key="24h", range_label="最近 24 小时",
                              focus="测试", model="test-model", events=9,
                              report_id=None, error="")
            snap = app._ai_state_snapshot()
            self.assertTrue(snap["running"])
            self.assertGreaterEqual(snap["elapsed_ms"], 2000)
            self.assertEqual(snap["range_key"], "24h")
            app._ai_state_set(running=False, finished_at=int(time.time()))
            self.assertFalse(app._ai_state_snapshot()["running"])
        finally:
            app._ai_state_set(**old)

class CsvAndSessionTest(unittest.TestCase):
    def test_csv_formula_prefix_is_escaped(self):
        line = app.Handler._csv_line(["=1+1", "+1", "-2", "@x", "normal"])
        row = next(csv.reader(io.StringIO(line)))
        self.assertEqual(row, ["'=1+1", "'+1", "'-2", "'@x", "normal"])

    def test_session_claims_require_csrf(self):
        token = app._sign_session("admin", 3)
        claims = app._session_claims(token)
        self.assertEqual(claims["u"], "admin")
        self.assertGreaterEqual(len(claims["csrf"]), 16)
        old = app._b64e(json.dumps({"u": "admin", "v": 3,
                                    "exp": int(time.time()) + 3600},
                                   separators=(",", ":")).encode("utf-8"))
        sig = hmac.new(config.SECRET_KEY.encode("utf-8"), old.encode("ascii"), hashlib.sha256).hexdigest()
        self.assertIsNone(app._session_claims(old + "." + sig))
        old_secure = config.COOKIE_SECURE
        config.COOKIE_SECURE = True
        try:
            self.assertIn("; Secure", app._session_cookie("admin", 3))
        finally:
            config.COOKIE_SECURE = old_secure


class ResetTest(unittest.TestCase):
    def test_reset_clears_events_but_keeps_settings(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        store.init_db(conn)
        conn.execute(
            "INSERT INTO events(event_id,created_at,host) VALUES(?,?,?)",
            ("e1", int(time.time()), "example.com"),
        )
        store.set_setting(conn, "theme", "dark")
        conn.commit()
        store.reset_mirror(conn)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 0)
        self.assertEqual(store.get_setting(conn, "theme"), "dark")
        conn.close()


if __name__ == "__main__":
    unittest.main()
