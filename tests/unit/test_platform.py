"""存储层与脱敏单元测试。"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)))))


class TestMemoryStore:
    def test_nonce_replay(self):
        from platform.stores import MemoryStore
        st = MemoryStore()
        assert st.nonce_use("s1", "n1", 60) is True
        assert st.nonce_use("s1", "n1", 60) is False   # 重放拒绝
        assert st.nonce_use("s2", "n1", 60) is True    # 跨会话独立

    def test_challenge_one_time(self):
        from platform.stores import MemoryStore
        import threading
        import time
        st = MemoryStore()
        st.challenge_put("c1", {"v": 1}, 60)
        assert st.challenge_take("c1") == {"v": 1}
        assert st.challenge_take("c1") is None          # 一次性
        st.challenge_put("c2", {"v": 2}, 0.05)
        time.sleep(0.08)
        assert st.challenge_take("c2") is None          # TTL 过期

    def test_owner_routing(self):
        from platform.stores import MemoryStore
        st = MemoryStore()
        st.owner_set("s1", "node-a", 60)
        assert st.owner_get("s1") == "node-a"
        st.owner_set("s1", "node-b", 60)
        assert st.owner_get("s1") == "node-b"           # 后写覆盖

    def test_rr_round_robin(self):
        from platform.stores import MemoryStore
        st = MemoryStore()
        seq = [st.rr_next() for _ in range(4)]
        assert seq[0] != seq[1] or len(set(seq)) > 1

    def test_rate_limit(self):
        from platform.stores import MemoryStore
        st = MemoryStore()
        hits = [st.rate_hit("k", 10, 3) for _ in range(5)]
        assert hits == [True, True, True, False, False]

    def test_idempotency(self):
        from platform.stores import MemoryStore
        st = MemoryStore()
        assert st.idem_get("nope") is None
        st.idem_put("k1", '{"ok":true}', 60)
        assert st.idem_get("k1") == '{"ok":true}'

    def test_token_store(self):
        from platform.stores import MemoryStore
        st = MemoryStore()
        st.token_put("tok", "s1", 60)
        assert st.token_get("tok") == "s1"
        st.token_delete("tok")
        assert st.token_get("tok") is None


class TestSanitize:
    def test_scrub_sensitive_keys(self):
        from platform.sanitize import scrub, REDACTED
        obj = {"key_hash": "abc123", "nested": {"sigma": "ff00"},
               "safe": 1, "list": [{"private_key": "x"}]}
        out = scrub(obj)
        assert out["key_hash"] == REDACTED
        assert out["nested"]["sigma"] == REDACTED
        assert out["safe"] == 1
        assert out["list"][0]["private_key"] == REDACTED

    def test_scrub_text(self):
        from platform.sanitize import scrub_text, REDACTED
        t = 'leak key_hash=deadbeefdeadbeefdeadbeef end'
        out = scrub_text(t)
        assert REDACTED in out and "deadbeef" not in out

    def test_log_filter(self):
        import logging
        from platform.sanitize import SanitizingFilter, REDACTED
        f = SanitizingFilter()
        rec = logging.LogRecord("t", logging.INFO, __file__, 1,
                                'leak key_hash=ffff0000ffff0000ffff end',
                                None, None)
        assert f.filter(rec) is True
        assert REDACTED in rec.msg


class TestErrorModel:
    def test_api_error_json(self):
        from platform.errors import api_error, E_NONCE_REPLAY
        e = api_error(E_NONCE_REPLAY, stage="st_net",
                      details={"nonce": "n1"})
        j = e.to_json(trace_id="t-123")
        err = j["error"]
        assert err["code"] == "NONCE_REPLAY"
        assert set(err) >= {"code", "message", "stage", "trace_id",
                            "retryable", "details"}
        assert err["retryable"] is False
        assert err["details"] == {"nonce": "n1"}

    def test_stable_codes(self):
        from platform.errors import (E_SESSION_OWNER_UNAVAILABLE,
                                     E_TICKET_BINDING_MISMATCH,
                                     E_TOOL_NOT_PERMITTED)
        assert E_SESSION_OWNER_UNAVAILABLE[2] == 503
        assert E_SESSION_OWNER_UNAVAILABLE[3] is True     # retryable
        assert E_TICKET_BINDING_MISMATCH[0] == "TICKET_BINDING_MISMATCH"
        assert E_TOOL_NOT_PERMITTED[2] == 403


class TestDB:
    def test_sqlite_audit_chain(self, tmp_path):
        from platform.db import Database
        db = Database(sqlite_path=str(tmp_path / "t.db"))
        for i in range(3):
            db.audit_append(scope="ticket:t1", event_type=f"ev{i}",
                            result="success", session_id="s1",
                            node_id="n1", ticket_id="t1")
        v = db.audit_verify_chain("ticket:t1")
        assert v["intact"] is True
        ev = db.audit_query(session_id="s1")
        assert len(ev) == 3

    def test_ticket_grant_tables(self, tmp_path):
        from platform.db import Database
        db = Database(sqlite_path=str(tmp_path / "t.db"))
        db.insert_ticket("tk1", "s1", kind="session_credential", pair_id="",
                         parent_ticket_id="", expires_at=9999.0,
                         status="issued")
        db.insert_grant("g1", "s1", {"tools": ["system.status"],
                                     "actions": ["read"]},
                        expires_at=9999.0)
        g = db.get_grant("g1")
        assert g["claims"]["tools"] == ["system.status"]
        db.upsert_device("did-x", "udid", "lab")
        d = db.get_device("did-x")
        assert d["label"] == "lab"
