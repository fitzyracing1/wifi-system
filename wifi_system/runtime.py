"""The system that lives on the Wi-Fi signal: persistent state + command execution.

Everything the node knows is in one SQLite file (state.db): the key-value store,
trusted peers (with replay-protection sequence numbers), telemetry counters,
snapshots and received beacons.  Commands arrive as verified radio messages and
are answered with (status byte || data).  Pass state_dir=":memory:" for a throw-away node.
"""
from __future__ import annotations

import ast
import hashlib
import json
import math
import operator
import os
import sqlite3
import struct
import time
from typing import Callable

from .protocol import MAX_MESSAGE, MsgType, node_id_of

OK, BAD_REQUEST, NOT_FOUND, TOO_LARGE, BAD_TASK, TASK_FAILED, DENIED = 0, 1, 2, 3, 4, 5, 6
STATUS_NAMES = {OK: "OK", BAD_REQUEST: "BAD_REQUEST", NOT_FOUND: "NOT_FOUND", TOO_LARGE: "TOO_LARGE",
                BAD_TASK: "BAD_TASK", TASK_FAILED: "TASK_FAILED", DENIED: "DENIED"}

MAX_KEY = 64
MAX_VALUE = 4096
COUNTERS = ["air_rx", "frames_rx", "frames_tx", "fcs_fail", "bad_oui", "malformed", "untrusted", "bad_sig",
            "replay", "dropped_bg", "dup_chunks", "msgs_ok", "cmds_exec", "responses_rx", "reply_retx",
            "beacons_rx", "beacons_tx", "dup_beacons"]


# ---- argument packing: u8 count, then (u16 len, bytes) per arg -------------
def pack_args(args: list[bytes]) -> bytes:
    out = bytearray([len(args)])
    for a in args:
        out += struct.pack(">H", len(a)) + a
    return bytes(out)


def unpack_args(data: bytes) -> list[bytes]:
    if not data:
        return []
    n, pos, out = data[0], 1, []
    for _ in range(n):
        if pos + 2 > len(data):
            raise ValueError("truncated args")
        (ln,) = struct.unpack(">H", data[pos:pos + 2])
        pos += 2
        if pos + ln > len(data):
            raise ValueError("truncated args")
        out.append(data[pos:pos + ln])
        pos += ln
    if pos != len(data):
        raise ValueError("trailing bytes")
    return out


def jdump(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()


# ---- safe math ----------------------------------------------------------------
_BIN = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod, ast.Pow: operator.pow}
_UN = {ast.UAdd: operator.pos, ast.USub: operator.neg}
_FUNCS = {"sqrt": math.sqrt, "sin": math.sin, "cos": math.cos, "tan": math.tan, "log": math.log,
          "log2": math.log2, "log10": math.log10, "exp": math.exp, "abs": abs, "min": min, "max": max,
          "round": round, "floor": math.floor, "ceil": math.ceil, "hypot": math.hypot}
_CONST = {"pi": math.pi, "e": math.e, "tau": math.tau}


def safe_eval(expr: str):
    if len(expr) > 200:
        raise ValueError("expression too long")
    tree = ast.parse(expr.strip(), mode="eval")

    def ev(n, depth=0):
        if depth > 30:
            raise ValueError("expression too deep")
        if isinstance(n, ast.Expression):
            return ev(n.body, depth + 1)
        if isinstance(n, ast.Constant) and type(n.value) in (int, float):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in _BIN:
            a, b = ev(n.left, depth + 1), ev(n.right, depth + 1)
            if isinstance(n.op, ast.Pow) and (abs(b) > 64 or abs(a) > 1e9):
                raise ValueError("pow out of range")
            return _BIN[type(n.op)](a, b)
        if isinstance(n, ast.UnaryOp) and type(n.op) in _UN:
            return _UN[type(n.op)](ev(n.operand, depth + 1))
        if isinstance(n, ast.Name) and n.id in _CONST:
            return _CONST[n.id]
        if (isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in _FUNCS
                and not n.keywords and len(n.args) <= 4):
            return _FUNCS[n.func.id](*[ev(a, depth + 1) for a in n.args])
        raise ValueError(f"disallowed syntax: {type(n).__name__}")

    r = ev(tree)
    if isinstance(r, int) and abs(r) > 10 ** 60:
        raise ValueError("result too large")
    return r


# ---- the runtime --------------------------------------------------------------
class Runtime:
    def __init__(self, state_dir: str, name: str = "node", clock: Callable[[], float] = time.time):
        if state_dir != ":memory:":
            os.makedirs(state_dir, exist_ok=True)
        self.dir = state_dir
        self.clock = clock
        self.db = sqlite3.connect(":memory:" if state_dir == ":memory:" else os.path.join(state_dir, "state.db"),
                                  check_same_thread=False)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value BLOB, updated REAL, version INTEGER);
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY, value INTEGER);
            CREATE TABLE IF NOT EXISTS peers(node_id INTEGER PRIMARY KEY, name TEXT, public BLOB, last_seq INTEGER, last_bseq INTEGER);
            CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, sha256 TEXT, keys INTEGER, body BLOB);
            CREATE TABLE IF NOT EXISTS beacons(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, node_id INTEGER, seq INTEGER, payload BLOB);
        """)
        self.boot_time = self.clock()
        self.last_rx: dict = {}
        if self.meta("first_boot") is None:
            self.set_meta("first_boot", repr(self.boot_time))
        self.set_meta("boots", str(int(self.meta("boots") or "0") + 1))
        self.db.commit()
        self.name = name
        self.tasks: dict[str, Callable[[list[bytes]], bytes]] = {
            "echo": self._t_echo, "hash": self._t_hash, "eval-expr": self._t_eval,
            "uptime": self._t_uptime, "snapshot": self._t_snapshot,
        }

    # -- meta / counters / peers -----------------------------------------------
    def meta(self, k: str):
        r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r[0] if r else None

    def set_meta(self, k: str, v: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, v))

    def bump(self, name: str, by: int = 1) -> None:
        if by:
            self.db.execute("INSERT INTO counters VALUES(?,?) ON CONFLICT(name) DO UPDATE SET value=value+?",
                            (name, by, by))

    def counters(self) -> dict[str, int]:
        d = {k: 0 for k in COUNTERS}
        d.update(dict(self.db.execute("SELECT name,value FROM counters")))
        return d

    def trust(self, name: str, public: bytes) -> int:
        nid = node_id_of(public)
        self.db.execute("INSERT INTO peers(node_id,name,public) VALUES(?,?,?) ON CONFLICT(node_id) "
                        "DO UPDATE SET name=excluded.name, public=excluded.public", (nid, name, public))
        self.db.commit()
        return nid

    def trusted(self) -> dict[int, bytes]:
        return {nid: bytes(pub) for nid, pub in self.db.execute("SELECT node_id,public FROM peers")}

    def peer_name(self, nid: int) -> str:
        r = self.db.execute("SELECT name FROM peers WHERE node_id=?", (nid,)).fetchone()
        return r[0] if r else f"{nid:08x}"

    @staticmethod
    def _seq_state(last, seq: int) -> str:
        if last is None:
            return "new"
        d = (seq - last) & 0xFFFF
        return "dup" if d == 0 else ("new" if d <= 0x7FFF else "old")

    def seq_state(self, nid: int, seq: int) -> str:
        """Replay protection: 'new' (strictly newer mod 2^16), 'dup' (== last accepted) or 'old'."""
        r = self.db.execute("SELECT last_seq FROM peers WHERE node_id=?", (nid,)).fetchone()
        return self._seq_state(r[0] if r else None, seq)

    def accept_seq(self, nid: int, seq: int) -> None:
        self.db.execute("UPDATE peers SET last_seq=? WHERE node_id=?", (seq, nid))

    def accept_beacon_seq(self, nid: int, seq: int) -> str:
        r = self.db.execute("SELECT last_bseq FROM peers WHERE node_id=?", (nid,)).fetchone()
        st = self._seq_state(r[0] if r else None, seq)
        if st == "new":
            self.db.execute("UPDATE peers SET last_bseq=? WHERE node_id=?", (seq, nid))
        return st

    def next_tx_seq(self) -> int:
        s = (int(self.meta("tx_seq") or "0") + 1) & 0xFFFF
        self.set_meta("tx_seq", str(s))
        return s

    # -- key-value ----------------------------------------------------------------
    def kv_count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM kv").fetchone()[0]

    def uptime(self) -> float:
        return self.clock() - self.boot_time

    def age(self) -> float:
        return self.clock() - float(self.meta("first_boot"))

    # -- dispatch -----------------------------------------------------------------
    def execute(self, msg_type: int, payload: bytes, ctx: dict | None = None) -> bytes:
        """Run one command; returns  status_byte || data."""
        ctx = ctx or {}
        self.last_rx = ctx
        try:
            if msg_type == MsgType.PING:
                return self._ok(self._ping(ctx))
            if msg_type == MsgType.STATUS:
                return self._ok(self._status())
            args = unpack_args(payload)
            if msg_type == MsgType.SET:
                return self._set(args)
            if msg_type == MsgType.GET:
                return self._get(args)
            if msg_type == MsgType.DEL:
                return self._del(args)
            if msg_type == MsgType.LIST:
                return self._list(args)
            if msg_type in (MsgType.TASK, MsgType.RUN):
                return self._task(args)
        except (ValueError, UnicodeDecodeError) as e:
            return self._err(BAD_REQUEST, str(e))
        return self._err(BAD_REQUEST, f"unknown command {msg_type}")

    @staticmethod
    def _ok(data: bytes = b"") -> bytes:
        return bytes([OK]) + data

    @staticmethod
    def _err(code: int, msg: str = "") -> bytes:
        return bytes([code]) + msg.encode()[:120]

    def _key(self, a: bytes) -> str:
        k = a.decode("utf-8")
        if not k or len(a) > MAX_KEY:
            raise ValueError("bad key")
        return k

    def _ping(self, ctx) -> bytes:
        return jdump({"node": f"{ctx.get('node_id', 0):08x}", "name": self.name, "mac": ctx.get("mac"),
                      "uptime_s": round(self.uptime(), 3), "age_s": round(self.age(), 3),
                      "clock": round(self.clock(), 3), "rssi_dbm": ctx.get("rssi_dbm"),
                      "freq_mhz": ctx.get("freq"), "boots": int(self.meta("boots"))})

    def _status(self) -> bytes:
        c = self.counters()
        return jdump({"health": "ok", "name": self.name, "keys": self.kv_count(),
                      "peers": self.db.execute("SELECT COUNT(*) FROM peers").fetchone()[0],
                      "air_rx": c["air_rx"], "frames_rx": c["frames_rx"], "frames_tx": c["frames_tx"],
                      "rejected": {k: c[k] for k in ("fcs_fail", "bad_oui", "malformed", "untrusted",
                                                      "bad_sig", "replay", "dropped_bg")},
                      "cmds": c["cmds_exec"], "beacons_tx": c["beacons_tx"], "beacons_rx": c["beacons_rx"],
                      "uptime_s": round(self.uptime(), 3), "boots": int(self.meta("boots"))})

    def _set(self, a) -> bytes:
        if len(a) != 2:
            return self._err(BAD_REQUEST, "SET key value")
        k = self._key(a[0])
        if len(a[1]) > MAX_VALUE:
            return self._err(TOO_LARGE, f"value > {MAX_VALUE}")
        now = self.clock()
        self.db.execute("INSERT INTO kv VALUES(?,?,?,1) ON CONFLICT(key) DO UPDATE SET value=?,updated=?,version=version+1",
                        (k, a[1], now, a[1], now))
        v = self.db.execute("SELECT version FROM kv WHERE key=?", (k,)).fetchone()[0]
        return self._ok(str(v).encode())

    def _get(self, a) -> bytes:
        if len(a) != 1:
            return self._err(BAD_REQUEST, "GET key")
        r = self.db.execute("SELECT value FROM kv WHERE key=?", (self._key(a[0]),)).fetchone()
        return self._ok(bytes(r[0])) if r else self._err(NOT_FOUND, "no such key")

    def _del(self, a) -> bytes:
        if len(a) != 1:
            return self._err(BAD_REQUEST, "DEL key")
        cur = self.db.execute("DELETE FROM kv WHERE key=?", (self._key(a[0]),))
        return self._ok(b"1") if cur.rowcount else self._err(NOT_FOUND, "no such key")

    def _list(self, a) -> bytes:
        prefix = a[0].decode("utf-8") if a else ""
        keys = [r[0] for r in self.db.execute("SELECT key FROM kv WHERE substr(key,1,?)=? ORDER BY key",
                                              (len(prefix), prefix))]
        out, more = [], 0
        for k in keys:
            if len(jdump({"n": len(keys), "keys": out + [k]})) > MAX_MESSAGE - 64:
                more = len(keys) - len(out)
                break
            out.append(k)
        return self._ok(jdump({"n": len(keys), "keys": out, "more": more}))

    # -- tasks ----------------------------------------------------------------------
    def _task(self, a) -> bytes:
        if not a or not a[0]:
            return self._ok(jdump(sorted(self.tasks)))
        name = a[0].decode("utf-8")
        fn = self.tasks.get(name)
        if fn is None:
            return self._err(BAD_TASK, f"task not allowlisted: {name}")
        try:
            return self._ok(fn(a[1:]))
        except (ValueError, ArithmeticError, SyntaxError, TypeError, OverflowError) as e:
            return self._err(TASK_FAILED, f"{type(e).__name__}: {e}")

    @staticmethod
    def _t_echo(a) -> bytes:
        return b" ".join(a)

    def _t_hash(self, a) -> bytes:
        if not a:
            raise ValueError("hash <data|@key>")
        data = a[0]
        if data.startswith(b"@") and len(data) > 1:
            r = self.db.execute("SELECT value FROM kv WHERE key=?", (data[1:].decode(),)).fetchone()
            if not r:
                raise ValueError("no such key")
            data = bytes(r[0])
        return hashlib.sha256(data).hexdigest().encode()

    @staticmethod
    def _t_eval(a) -> bytes:
        if len(a) != 1:
            raise ValueError("eval-expr <expression>")
        r = safe_eval(a[0].decode("utf-8"))
        return repr(r).encode()

    def _t_uptime(self, a) -> bytes:
        return jdump({"uptime_s": round(self.uptime(), 3), "age_s": round(self.age(), 3),
                      "boots": int(self.meta("boots"))})

    def _dump(self) -> bytes:
        rows = self.db.execute("SELECT key,value,version FROM kv ORDER BY key").fetchall()
        return jdump({"keys": {k: {"hex": bytes(v).hex(), "ver": ver} for k, v, ver in rows}})

    def _t_snapshot(self, a) -> bytes:
        if a and a[0] == b"dump":
            return self._dump()
        body = self._dump()
        digest = hashlib.sha256(body).hexdigest()
        cur = self.db.execute("INSERT INTO snapshots(ts,sha256,keys,body) VALUES(?,?,?,?)",
                              (self.clock(), digest, self.kv_count(), body))
        return jdump({"id": cur.lastrowid, "sha256": digest, "keys": self.kv_count(), "bytes": len(body)})

    # -- beacons ------------------------------------------------------------------
    def alerts(self) -> list[str]:
        return [f"{k[6:]}={bytes(v).decode('utf-8', 'replace')}" for k, v in
                self.db.execute("SELECT key,value FROM kv WHERE key LIKE 'alert/%' ORDER BY key")]

    def beacon_payload(self, max_len: int, extra_alert: str | None = None) -> bytes:
        """Compact JSON state summary that fits in one signed frame; alerts are dropped (counted) to fit."""
        c = self.counters()
        al = ([extra_alert] if extra_alert else []) + self.alerts()
        al = [a[:48] for a in al]
        dropped = 0
        while True:
            doc = {"n": self.name, "t": round(self.clock(), 1), "up": round(self.uptime(), 1),
                   "k": self.kv_count(), "rx": c["frames_rx"], "tx": c["frames_tx"], "al": al}
            if dropped:
                doc["more"] = dropped
            out = jdump(doc)
            if len(out) <= max_len or not al:
                return out[:max_len] if len(out) > max_len else out
            al = al[:-1]
            dropped += 1

    def record_beacon(self, nid: int, seq: int, payload: bytes) -> None:
        self.db.execute("INSERT INTO beacons(ts,node_id,seq,payload) VALUES(?,?,?,?)",
                        (self.clock(), nid, seq, payload))

    def commit(self) -> None:
        self.db.commit()

    def close(self) -> None:
        self.db.commit()
        self.db.close()
