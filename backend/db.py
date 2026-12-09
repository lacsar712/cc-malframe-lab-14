# -*- coding: utf-8 -*-
from __future__ import annotations
import os
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

DATA = Path(os.environ.get("MALFRAME_DATA") or "/data")
DB_PATH = DATA / "malframe.sqlite3"

# 线程级连接复用：门闩热路径每笔写会多次取连接，复用可避免重复建连与 PRAGMA 开销
_TLS = threading.local()

SCHEMA = """

CREATE TABLE IF NOT EXISTS sample_inbound(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sample_tag TEXT NOT NULL,
  blob_kind TEXT NOT NULL,
  size_bytes REAL NOT NULL,
  fixture_path TEXT,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS frame_parse(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  frame_no TEXT NOT NULL,
  sample_tag TEXT NOT NULL,
  magic_hex TEXT NOT NULL,
  payload_len REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS inflate_job(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  job_no TEXT NOT NULL,
  frame_no TEXT NOT NULL,
  algo TEXT NOT NULL,
  ratio REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS archive_expand(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  arc_no TEXT NOT NULL,
  job_no TEXT NOT NULL,
  inner_count REAL NOT NULL,
  depth REAL NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS checksum_verify(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chk_no TEXT NOT NULL,
  arc_no TEXT NOT NULL,
  algo TEXT NOT NULL,
  expect_hex TEXT NOT NULL,
  got_hex TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS fight_report(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rpt_no TEXT NOT NULL,
  chk_no TEXT NOT NULL,
  score REAL NOT NULL,
  verdict TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS release_sign(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rel_no TEXT NOT NULL,
  rpt_no TEXT NOT NULL,
  signer TEXT NOT NULL,
  seal TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  table_name TEXT, row_id INTEGER, action TEXT, detail TEXT, actor TEXT, created_at TEXT
);

-- 正式对抗册锁：落锁即永久，不提供降级/删除路径
CREATE TABLE IF NOT EXISTS formal_lock(
  lock_key TEXT PRIMARY KEY,
  rpt_no TEXT,
  status TEXT NOT NULL,
  actor TEXT,
  created_at TEXT,
  updated_at TEXT
);

-- 畸形包隔离区：清理后同标号再点入库一律拒
CREATE TABLE IF NOT EXISTS mal_quarantine(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sample_tag TEXT NOT NULL,
  blob_kind TEXT,
  size_bytes REAL,
  fixture_path TEXT,
  reason TEXT NOT NULL,
  origin_table TEXT,
  origin_id INTEGER,
  actor TEXT,
  created_at TEXT NOT NULL,
  cleared_at TEXT,
  clear_actor TEXT
);
CREATE INDEX IF NOT EXISTS idx_quar_tag ON mal_quarantine(sample_tag);

-- 键级写租约：同对抗册键双口抢回写时后者直接拒，互不覆盖
CREATE TABLE IF NOT EXISTS write_lease(
  lease_key TEXT PRIMARY KEY,
  holder TEXT,
  created_mono REAL,
  created_at TEXT
);

-- 入库拒因留痕（含正式锁拦截、隔离区拦截、双口争用）
CREATE TABLE IF NOT EXISTS write_block_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope TEXT,
  lock_key TEXT,
  reason TEXT,
  actor TEXT,
  created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_block_time ON write_block_log(created_at);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _open_conn(path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=15, check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    # 争用快速失败（2s）：双口抢回写应立刻 409，而不是长等拖垮聚合吞吐
    conn.execute("PRAGMA busy_timeout=2000")
    return conn


# 全局唯一写连接：所有写事务经它 + 进程写锁串行，规避多连接 WAL 写者交接的高延迟
_WRITE_CONN: sqlite3.Connection | None = None
_WRITE_CONN_LOCK = threading.Lock()


def _sync_mode() -> str:
    mode = os.environ.get("MALFRAME_SYNC", "NORMAL").upper()
    return mode if mode in ("NORMAL", "FULL", "OFF") else "NORMAL"


def write_connect() -> sqlite3.Connection:
    global _WRITE_CONN
    DATA.mkdir(parents=True, exist_ok=True)
    if _WRITE_CONN is None:
        with _WRITE_CONN_LOCK:
            if _WRITE_CONN is None:
                conn = _open_conn(DB_PATH)
                # 写连接显式套用同步级别与 WAL；惰性创建也不能漏，否则默认 FULL 拖垮 commit
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute(f"PRAGMA synchronous={_sync_mode()}")
                conn.execute("PRAGMA wal_autocheckpoint=20000")
                _WRITE_CONN = conn
    return _WRITE_CONN


def connect() -> sqlite3.Connection:
    DATA.mkdir(parents=True, exist_ok=True)
    # 读/通用连接按线程复用，避免重复建连与 PRAGMA 开销
    conn = getattr(_TLS, "conn", None)
    if conn is not None:
        try:
            conn.execute("SELECT 1")
            return conn
        except sqlite3.Error:
            _TLS.conn = None
    _TLS.conn = _open_conn(DB_PATH)
    return _TLS.conn


def ensure_db() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    with connect() as conn:
        # WAL 与同步级别只在建库时设一次（WAL 持久化；同步级别在写连接创建时再显式套一遍）
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute(f"PRAGMA synchronous={_sync_mode()}")
        # 拉大自动检查点，避免高频写入中 checkpoint 抢占写锁造成吞吐塌陷
        conn.execute("PRAGMA wal_autocheckpoint=20000")
        conn.executescript(SCHEMA)
        conn.commit()


def audit(table: str, row_id: int, action: str, detail: str, actor: str) -> None:
    conn = connect()
    conn.execute(
        "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at) VALUES (?,?,?,?,?,?)",
        (table, row_id, action, detail, actor, now_iso()),
    )
    # 若调用点已在门闩事务内，折叠进该事务一起提交，避免每笔多次 fsync
    if not conn.in_transaction:
        conn.commit()
