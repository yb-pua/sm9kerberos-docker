"""持久层：PostgreSQL（多节点） / SQLite（单节点回退）。

只保存非敏感元数据与审计事件：
- users / devices：DID 与标签，不含任何密钥材料
- sessions / tickets / grants：ID、状态、时间窗（不存票据载荷/签名）
- audit_events：SM3 哈希链（按 scope 链式）
- node_runs：节点运行记录

BioKey/key_hash/σ/私钥/主私钥/票据原文/人脸数据一律不入库。
"""

import json
import os
import threading
import time

from core.common import sm3


SCHEMA_PG = """
CREATE TABLE IF NOT EXISTS users (
  user_did TEXT PRIMARY KEY, label TEXT, enrolled_at DOUBLE PRECISION,
  last_seen_at DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS devices (
  agent_did TEXT PRIMARY KEY, user_did TEXT, label TEXT,
  created_at DOUBLE PRECISION, revoked_at DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY, user_did TEXT, state TEXT, owner_node TEXT,
  created_at DOUBLE PRECISION, ended_at DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS tickets (
  ticket_id TEXT PRIMARY KEY, session_id TEXT, kind TEXT, pair_id TEXT,
  parent_ticket_id TEXT, issued_at DOUBLE PRECISION,
  expires_at DOUBLE PRECISION, status TEXT);
CREATE TABLE IF NOT EXISTS grants (
  grant_id TEXT PRIMARY KEY, session_id TEXT, claims TEXT,
  created_at DOUBLE PRECISION, expires_at DOUBLE PRECISION,
  revoked_at DOUBLE PRECISION);
CREATE TABLE IF NOT EXISTS audit_events (
  seq BIGSERIAL PRIMARY KEY, ts DOUBLE PRECISION, scope TEXT,
  ticket_id TEXT, session_id TEXT, node_id TEXT, event_type TEXT,
  result TEXT, trace_id TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
CREATE INDEX IF NOT EXISTS idx_audit_scope ON audit_events(scope, seq);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id);
CREATE INDEX IF NOT EXISTS idx_audit_ticket ON audit_events(ticket_id);
CREATE TABLE IF NOT EXISTS node_runs (
  node_id TEXT PRIMARY KEY, hostname TEXT, started_at DOUBLE PRECISION,
  last_seen DOUBLE PRECISION, health TEXT);
CREATE TABLE IF NOT EXISTS data_general (
  resource_id TEXT, record_id TEXT, payload TEXT,
  PRIMARY KEY(resource_id, record_id));
CREATE TABLE IF NOT EXISTS data_important (
  resource_id TEXT, record_id TEXT, payload TEXT,
  PRIMARY KEY(resource_id, record_id));
CREATE TABLE IF NOT EXISTS data_core (
  resource_id TEXT, record_id TEXT, payload TEXT,
  PRIMARY KEY(resource_id, record_id));
"""

SCHEMA_SQLITE = """
CREATE TABLE IF NOT EXISTS users (
  user_did TEXT PRIMARY KEY, label TEXT, enrolled_at REAL, last_seen_at REAL);
CREATE TABLE IF NOT EXISTS devices (
  agent_did TEXT PRIMARY KEY, user_did TEXT, label TEXT,
  created_at REAL, revoked_at REAL);
CREATE TABLE IF NOT EXISTS sessions (
  session_id TEXT PRIMARY KEY, user_did TEXT, state TEXT, owner_node TEXT,
  created_at REAL, ended_at REAL);
CREATE TABLE IF NOT EXISTS tickets (
  ticket_id TEXT PRIMARY KEY, session_id TEXT, kind TEXT, pair_id TEXT,
  parent_ticket_id TEXT, issued_at REAL, expires_at REAL, status TEXT);
CREATE TABLE IF NOT EXISTS grants (
  grant_id TEXT PRIMARY KEY, session_id TEXT, claims TEXT,
  created_at REAL, expires_at REAL, revoked_at REAL);
CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, scope TEXT,
  ticket_id TEXT, session_id TEXT, node_id TEXT, event_type TEXT,
  result TEXT, trace_id TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
CREATE INDEX IF NOT EXISTS idx_audit_scope ON audit_events(scope, seq);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id);
CREATE INDEX IF NOT EXISTS idx_audit_ticket ON audit_events(ticket_id);
CREATE TABLE IF NOT EXISTS node_runs (
  node_id TEXT PRIMARY KEY, hostname TEXT, started_at REAL,
  last_seen REAL, health TEXT);
CREATE TABLE IF NOT EXISTS data_general (
  resource_id TEXT, record_id TEXT, payload TEXT,
  PRIMARY KEY(resource_id, record_id));
CREATE TABLE IF NOT EXISTS data_important (
  resource_id TEXT, record_id TEXT, payload TEXT,
  PRIMARY KEY(resource_id, record_id));
CREATE TABLE IF NOT EXISTS data_core (
  resource_id TEXT, record_id TEXT, payload TEXT,
  PRIMARY KEY(resource_id, record_id));
"""


class Database:
    """同步小并发访问；线程锁串行化。生产可换连接池。"""

    def __init__(self, pg_dsn: str = "", sqlite_path: str = "v9.db"):
        self._lock = threading.RLock()
        self._pg = bool(pg_dsn)
        if self._pg:
            import psycopg2
            self._conn = psycopg2.connect(pg_dsn)
        else:
            import sqlite3
            self._conn = sqlite3.connect(sqlite_path, check_same_thread=False)
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._ph = "%s" if self._pg else "?"
        schema = SCHEMA_PG if self._pg else SCHEMA_SQLITE
        with self._lock:
            cur = self._conn.cursor()
            # sqlite3 的 execute 不允许多语句脚本，逐条执行
            for stmt in [s.strip() for s in schema.split(";") if s.strip()]:
                cur.execute(stmt)
            self._conn.commit()
        self._seed_paper_resources()

    def _seed_paper_resources(self):
        fixtures = {
            "data_general": ("general:status", "G-001",
                             {"value": "general-demo-record"}),
            "data_important": ("important:records", "I-001",
                               {"value": "important-demo-record"}),
            "data_core": ("core:records", "C-001",
                          {"value": "core-demo-record"}),
        }
        for table, (resource_id, record_id, payload) in fixtures.items():
            self._exec(
                f"INSERT INTO {table}(resource_id,record_id,payload) "
                f"VALUES({self._ph},{self._ph},{self._ph}) "
                f"ON CONFLICT (resource_id,record_id) DO NOTHING",
                (resource_id, record_id,
                 json.dumps(payload, ensure_ascii=False, sort_keys=True)))

    def _exec(self, sql, args=(), fetch=False):
        """返回 (rows|None, rowcount)。"""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(sql, args)
            rows = cur.fetchall() if fetch else None
            rc = cur.rowcount
            self._conn.commit()
            return rows, rc

    # ------------------------------------------------------------------
    def upsert_user(self, user_did: str, label: str):
        now = time.time()
        if self._pg:
            self._exec(
                "INSERT INTO users(user_did,label,enrolled_at,last_seen_at) "
                "VALUES(%s,%s,%s,%s) ON CONFLICT (user_did) DO UPDATE "
                "SET last_seen_at=EXCLUDED.last_seen_at",
                (user_did, label, now, now))
        else:
            self._exec(
                "INSERT INTO users(user_did,label,enrolled_at,last_seen_at) "
                "VALUES(?,?,?,?) ON CONFLICT (user_did) DO UPDATE "
                "SET last_seen_at=excluded.last_seen_at",
                (user_did, label, now, now))

    def upsert_device(self, agent_did: str, user_did: str, label: str):
        sql = (f"INSERT INTO devices(agent_did,user_did,label,created_at) "
               f"VALUES({self._ph},{self._ph},{self._ph},{self._ph}) "
               f"ON CONFLICT (agent_did) DO NOTHING")
        self._exec(sql, (agent_did, user_did, label, time.time()))

    def get_device(self, agent_did: str):
        rows, _ = self._exec(
            f"SELECT agent_did,user_did,label,created_at,revoked_at "
            f"FROM devices WHERE agent_did={self._ph}", (agent_did,),
            fetch=True)
        if not rows:
            return None
        r = rows[0]
        return {"agent_did": r[0], "user_did": r[1], "label": r[2],
                "created_at": r[3], "revoked_at": r[4]}

    def upsert_session(self, session_id: str, user_did: str, state: str,
                       owner_node: str):
        col = "EXCLUDED.state" if self._pg else "excluded.state"
        self._exec(
            f"INSERT INTO sessions(session_id,user_did,state,owner_node,"
            f"created_at) VALUES({self._ph},{self._ph},{self._ph},{self._ph},"
            f"{self._ph}) ON CONFLICT (session_id) DO UPDATE SET state={col}",
            (session_id, user_did, state, owner_node, time.time()))

    def end_session(self, session_id: str):
        self._exec(f"UPDATE sessions SET ended_at={self._ph} "
                   f"WHERE session_id={self._ph}", (time.time(), session_id))

    def insert_ticket(self, ticket_id: str, session_id: str, kind: str,
                      pair_id: str, parent_ticket_id: str, expires_at: float,
                      status: str = "issued"):
        self._exec(
            f"INSERT INTO tickets(ticket_id,session_id,kind,pair_id,"
            f"parent_ticket_id,issued_at,expires_at,status) "
            f"VALUES({self._ph},{self._ph},{self._ph},{self._ph},{self._ph},"
            f"{self._ph},{self._ph},{self._ph}) ON CONFLICT (ticket_id) "
            f"DO NOTHING",
            (ticket_id, session_id, kind, pair_id, parent_ticket_id,
             time.time(), expires_at, status))

    def insert_grant(self, grant_id: str, session_id: str, claims: dict,
                     expires_at: float):
        self._exec(
            f"INSERT INTO grants(grant_id,session_id,claims,created_at,"
            f"expires_at) VALUES({self._ph},{self._ph},{self._ph},{self._ph},"
            f"{self._ph}) ON CONFLICT (grant_id) DO NOTHING",
            (grant_id, session_id, json.dumps(claims), time.time(),
             expires_at))

    def revoke_grant(self, grant_id: str) -> bool:
        _, rc = self._exec(
            f"UPDATE grants SET revoked_at={self._ph} WHERE grant_id="
            f"{self._ph} AND revoked_at IS NULL", (time.time(), grant_id))
        return rc > 0

    def get_grant(self, grant_id: str):
        rows, _ = self._exec(
            f"SELECT grant_id,session_id,claims,created_at,expires_at,"
            f"revoked_at FROM grants WHERE grant_id={self._ph}",
            (grant_id,), fetch=True)
        if not rows:
            return None
        r = rows[0]
        return {"grant_id": r[0], "session_id": r[1],
                "claims": json.loads(r[2] or "{}"), "created_at": r[3],
                "expires_at": r[4], "revoked_at": r[5]}

    def read_classified_resource(self, level: str, resource_id: str,
                                 limit: int = 20) -> list:
        tables = {"general": "data_general",
                  "important": "data_important", "core": "data_core"}
        table = tables.get(str(level).lower())
        if table is None:
            raise ValueError("invalid data level")
        rows, _ = self._exec(
            f"SELECT record_id,payload FROM {table} WHERE resource_id="
            f"{self._ph} ORDER BY record_id LIMIT {max(1, min(int(limit), 100))}",
            (resource_id,), fetch=True)
        return [{"id": r[0], **json.loads(r[1] or "{}")} for r in rows]

    # ------------------------------------------------------------------
    # 审计链（SM3 哈希链：hash_n = SM3(prev_hash || canonical(event))）
    # ------------------------------------------------------------------
    @staticmethod
    def _audit_body(e: dict) -> str:
        return json.dumps(
            {"ts": e["ts"], "scope": e["scope"], "type": e["event_type"],
             "result": e["result"], "trace_id": e.get("trace_id", ""),
             "detail": e.get("detail") or {}}, sort_keys=True)

    def audit_append(self, scope: str, event_type: str, result: str,
                     trace_id: str = "", ticket_id: str = "",
                     session_id: str = "", node_id: str = "",
                     detail: dict = None) -> dict:
        with self._lock:
            rows, _ = self._exec(
                f"SELECT hash FROM audit_events WHERE scope={self._ph} "
                f"ORDER BY seq DESC LIMIT 1", (scope,), fetch=True)
            prev_hash = rows[0][0] if rows else "GENESIS"
            ts = time.time()
            body = json.dumps(
                {"ts": ts, "scope": scope, "type": event_type,
                 "result": result, "trace_id": trace_id,
                 "detail": detail or {}}, sort_keys=True)
            h = sm3((prev_hash + body).encode()).hex()
            cur = self._conn.cursor()
            cur.execute(
                f"INSERT INTO audit_events(ts,scope,ticket_id,session_id,"
                f"node_id,event_type,result,trace_id,detail,prev_hash,hash) "
                f"VALUES({self._ph},{self._ph},{self._ph},{self._ph},"
                f"{self._ph},{self._ph},{self._ph},{self._ph},{self._ph},"
                f"{self._ph},{self._ph})",
                (ts, scope, ticket_id, session_id, node_id, event_type,
                 result, trace_id, json.dumps(detail or {}, sort_keys=True),
                 prev_hash, h))
            seq = cur.lastrowid
            self._conn.commit()
            return {"seq": seq, "ts": ts, "hash": h, "prev_hash": prev_hash}

    def audit_query(self, session_id: str = "", ticket_id: str = "",
                    limit: int = 200) -> list:
        sql = ("SELECT seq,ts,scope,ticket_id,session_id,node_id,event_type,"
               "result,trace_id,detail,prev_hash,hash FROM audit_events")
        conds, args = [], []
        if session_id:
            conds.append(f"session_id={self._ph}")
            args.append(session_id)
        if ticket_id:
            conds.append(f"(ticket_id={self._ph} OR scope={self._ph})")
            args += [ticket_id, f"ticket:{ticket_id}"]
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        sql += f" ORDER BY seq DESC LIMIT {int(limit)}"
        rows, _ = self._exec(sql, tuple(args), fetch=True)
        return [{"seq": r[0], "ts": r[1], "scope": r[2], "ticket_id": r[3],
                 "session_id": r[4], "node_id": r[5], "event_type": r[6],
                 "result": r[7], "trace_id": r[8],
                 "detail": json.loads(r[9] or "{}"),
                 "prev_hash": r[10], "hash": r[11]} for r in rows]

    def audit_verify_chain(self, scope: str) -> dict:
        events = list(reversed(
            [e for e in self.audit_query(limit=100000) if e["scope"] == scope]))
        prev = "GENESIS"
        ok = True
        for e in events:
            expect = sm3((prev + self._audit_body(e)).encode()).hex()
            if e["prev_hash"] != prev or e["hash"] != expect:
                ok = False
                break
            prev = e["hash"]
        return {"scope": scope, "length": len(events), "intact": ok,
                "head_hash": events[-1]["hash"] if events else ""}

    # ------------------------------------------------------------------
    def node_upsert(self, node_id: str, hostname: str, started_at: float,
                    health: str):
        col = ("EXCLUDED.last_seen, health=EXCLUDED.health" if self._pg
               else "excluded.last_seen, health=excluded.health")
        self._exec(
            f"INSERT INTO node_runs(node_id,hostname,started_at,last_seen,"
            f"health) VALUES({self._ph},{self._ph},{self._ph},{self._ph},"
            f"{self._ph}) ON CONFLICT (node_id) DO UPDATE SET last_seen={col}",
            (node_id, hostname, started_at, time.time(), health))


def open_db(pg_dsn: str = "", fallback_dir: str = ".") -> Database:
    if pg_dsn:
        try:
            return Database(pg_dsn=pg_dsn)
        except Exception:
            pass
    return Database(sqlite_path=os.path.join(fallback_dir, "v9.db"))
