"""共享状态存储：Redis 实现 + 进程内 Memory 实现（单节点开发/测试）。

职责（全部为非敏感运行态）：
- 节点注册 / 心跳 / 健康表
- session_id → owner_node 路由
- challenge 一次性状态
- nonce 重放集合
- 限流窗口
- 幂等键缓存
- 会话令牌 → session_id

敏感材料（BioKey/key_hash/σ/私钥/主私钥）不进本层。
"""

import json
import threading
import time


class BaseStore:
    # ---- 节点注册 ----
    def node_register(self, node_id: str, info: dict, ttl: float): ...
    def node_heartbeat(self, node_id: str, extra: dict, ttl: float): ...
    def nodes(self) -> dict: ...            # {node_id: info}
    def rr_next(self) -> int: ...

    # ---- owner routing ----
    def owner_set(self, session_id: str, node_id: str, ttl: float): ...
    def owner_get(self, session_id: str): ...

    # ---- challenge ----
    def challenge_put(self, cid: str, data: dict, ttl: float):
        raise NotImplementedError

    def challenge_take(self, cid: str):
        """取出并立即删除（一次性）。返回 dict 或 None。"""
        raise NotImplementedError

    # ---- nonce 重放 ----
    def nonce_use(self, session_id: str, nonce: str, ttl: float) -> bool:
        """首次使用返回 True；重复返回 False。"""
        raise NotImplementedError

    # ---- 限流 ----
    def rate_hit(self, key: str, window: float, limit: int) -> bool:
        """窗口内未超限返回 True。"""
        raise NotImplementedError

    # ---- 幂等 ----
    def idem_get(self, key: str):
        raise NotImplementedError

    def idem_put(self, key: str, value: str, ttl: float):
        raise NotImplementedError

    # ---- 会话令牌 ----
    def token_put(self, token: str, session_id: str, ttl: float):
        raise NotImplementedError

    def token_get(self, token: str):
        raise NotImplementedError

    def token_delete(self, token: str):
        raise NotImplementedError

    # ---- 指标汇聚 ----
    def metrics_push(self, node_id: str, snapshot: dict, ttl: float):
        raise NotImplementedError

    def metrics_all(self) -> dict:
        return {}

    def ping(self) -> bool:
        return True


class MemoryStore(BaseStore):
    """进程内实现：单节点开发、单元测试与无 Redis 的回退模式。"""

    def __init__(self):
        self._lock = threading.RLock()
        self._nodes = {}
        self._owner = {}
        self._challenge = {}
        self._nonce = {}       # key -> expire_at
        self._rate = {}
        self._idem = {}
        self._token = {}
        self._metrics = {}
        self._rr = 0
        self._expire_at = {}   # generic ttl: key -> ts

    def _expired(self, key):
        ts = self._expire_at.get(key)
        return ts is not None and time.time() > ts

    def _sweep(self, now=None):
        now = now or time.time()
        for store in (self._nodes, self._challenge, self._owner,
                      self._token, self._idem, self._metrics):
            dead = [k for k, v in store.items()
                    if isinstance(v, tuple) and len(v) == 2 and v[1] < now]
            for k in dead:
                store.pop(k, None)
        dead_nonce = [k for k, ts in self._nonce.items() if ts < now]
        for k in dead_nonce:
            self._nonce.pop(k, None)

    # 节点
    def node_register(self, node_id, info, ttl):
        with self._lock:
            self._sweep()
            self._nodes[node_id] = (dict(info), time.time() + ttl)

    def node_heartbeat(self, node_id, extra, ttl):
        with self._lock:
            cur = self._nodes.get(node_id)
            base = cur[0] if cur else {}
            merged = dict(base)
            merged.update(extra)
            self._nodes[node_id] = (merged, time.time() + ttl)

    def nodes(self):
        with self._lock:
            self._sweep()
            return {k: dict(v[0]) for k, v in self._nodes.items()}

    def rr_next(self):
        with self._lock:
            self._rr += 1
            return self._rr

    # routing
    def owner_set(self, session_id, node_id, ttl):
        with self._lock:
            self._owner[session_id] = (node_id, time.time() + ttl)

    def owner_get(self, session_id):
        with self._lock:
            v = self._owner.get(session_id)
            if not v or v[1] < time.time():
                return None
            return v[0]

    # challenge
    def challenge_put(self, cid, data, ttl):
        with self._lock:
            self._challenge[cid] = (dict(data), time.time() + ttl)

    def challenge_take(self, cid):
        with self._lock:
            v = self._challenge.pop(cid, None)
            if not v:
                return None
            data, exp = v
            if exp < time.time():
                return None
            return data

    # nonce
    def nonce_use(self, session_id, nonce, ttl):
        with self._lock:
            self._sweep()
            k = f"{session_id}:{nonce}"
            if k in self._nonce:
                return False
            self._nonce[k] = time.time() + ttl
            return True

    # rate
    def rate_hit(self, key, window, limit):
        with self._lock:
            now = time.time()
            q = [t for t in self._rate.get(key, []) if t > now - window]
            if len(q) >= limit:
                self._rate[key] = q
                return False
            q.append(now)
            self._rate[key] = q
            return True

    # idempotency
    def idem_get(self, key):
        with self._lock:
            v = self._idem.get(key)
            if not v or v[1] < time.time():
                return None
            return v[0]

    def idem_put(self, key, value, ttl):
        with self._lock:
            self._idem[key] = (value, time.time() + ttl)

    # token
    def token_put(self, token, session_id, ttl):
        with self._lock:
            self._token[token] = (session_id, time.time() + ttl)

    def token_get(self, token):
        with self._lock:
            v = self._token.get(token)
            if not v or v[1] < time.time():
                return None
            return v[0]

    def token_delete(self, token):
        with self._lock:
            self._token.pop(token, None)

    # metrics
    def metrics_push(self, node_id, snapshot, ttl):
        with self._lock:
            self._metrics[node_id] = (snapshot, time.time() + ttl)

    def metrics_all(self):
        with self._lock:
            self._sweep()
            return {k: dict(v[0]) for k, v in self._metrics.items()}


class RedisStore(BaseStore):
    """Redis 实现（多节点模式必需）。

    key 规划：
      v9:nodes:<id>       hash   节点信息（TTL=心跳）
      v9:rr               counter round-robin 计数
      v9:owner:<sid>      string owner_node（TTL）
      v9:chal:<cid>       string json（一次性，GETDEL）
      v9:nonce:<sid>:<n>  SETNX  TTL
      v9:rl:<key>         list   时间窗
      v9:idem:<key>       string TTL
      v9:tok:<token>      string sid TTL
      v9:metrics:<node>   string json TTL
    """

    def __init__(self, url: str):
        import redis as redis_lib
        self._r = redis_lib.Redis.from_url(url, decode_responses=True,
                                           socket_timeout=5,
                                           socket_connect_timeout=5)

    def ping(self):
        try:
            return bool(self._r.ping())
        except Exception:
            return False

    # 节点
    def node_register(self, node_id, info, ttl):
        self._r.hset(f"v9:nodes:{node_id}", mapping={k: json.dumps(v)
                                                     for k, v in info.items()})
        self._r.expire(f"v9:nodes:{node_id}", int(ttl))

    def node_heartbeat(self, node_id, extra, ttl):
        key = f"v9:nodes:{node_id}"
        pipe = self._r.pipeline()
        for k, v in extra.items():
            pipe.hset(key, k, json.dumps(v))
        pipe.expire(key, int(ttl))
        pipe.execute()

    def nodes(self):
        out = {}
        for key in self._r.scan_iter("v9:nodes:*"):
            nid = key.split(":", 2)[2]
            raw = self._r.hgetall(key)
            out[nid] = {k: json.loads(v) for k, v in raw.items()}
        return out

    def rr_next(self):
        return int(self._r.incr("v9:rr"))

    # routing
    def owner_set(self, session_id, node_id, ttl):
        self._r.setex(f"v9:owner:{session_id}", int(ttl), node_id)

    def owner_get(self, session_id):
        v = self._r.get(f"v9:owner:{session_id}")
        return v

    # challenge
    def challenge_put(self, cid, data, ttl):
        self._r.setex(f"v9:chal:{cid}", int(ttl), json.dumps(data))

    def challenge_take(self, cid):
        raw = self._r.getdel(f"v9:chal:{cid}")
        if not raw:
            return None
        return json.loads(raw)

    # nonce
    def nonce_use(self, session_id, nonce, ttl):
        key = f"v9:nonce:{session_id}:{nonce}"
        return bool(self._r.set(key, "1", nx=True, ex=int(max(ttl, 1))))

    # rate
    def rate_hit(self, key, window, limit):
        rk = f"v9:rl:{key}"
        now = time.time()
        pipe = self._r.pipeline()
        pipe.lrem(rk, 0, "prune")           # no-op 保持 pipeline 形状
        cut = now - window
        pipe.lrange(rk, 0, -1)
        _, items = pipe.execute()
        keep = [x for x in items if float(x) > cut]
        if len(keep) >= limit:
            return False
        pipe = self._r.pipeline()
        pipe.rpush(rk, repr(now))
        pipe.ltrim(rk, -max(limit * 2, 100), -1)
        pipe.expire(rk, int(window) + 1)
        pipe.execute()
        return True

    # idempotency
    def idem_get(self, key):
        return self._r.get(f"v9:idem:{key}")

    def idem_put(self, key, value, ttl):
        self._r.setex(f"v9:idem:{key}", int(ttl), value)

    # token
    def token_put(self, token, session_id, ttl):
        self._r.setex(f"v9:tok:{token}", int(ttl), session_id)

    def token_get(self, token):
        return self._r.get(f"v9:tok:{token}")

    def token_delete(self, token):
        self._r.delete(f"v9:tok:{token}")

    # metrics
    def metrics_push(self, node_id, snapshot, ttl):
        self._r.setex(f"v9:metrics:{node_id}", int(ttl),
                      json.dumps(snapshot))

    def metrics_all(self):
        out = {}
        for key in self._r.scan_iter("v9:metrics:*"):
            nid = key.split(":", 2)[2]
            out[nid] = json.loads(self._r.get(key))
        return out


def open_store(redis_url: str = "") -> BaseStore:
    """优先 Redis；不可用或未配置时回退 Memory（单节点开发模式）。"""
    if redis_url:
        try:
            s = RedisStore(redis_url)
            if s.ping():
                return s
        except Exception:
            pass
    return MemoryStore()
