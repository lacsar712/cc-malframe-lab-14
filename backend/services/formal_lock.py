# -*- coding: utf-8 -*-
"""正式对抗册锁 · 畸形回写门闩。

规则（钉死，禁止改口）：
1. 对抗册（fight_report）一旦出现 status='正式'，对应键即落正式锁，锁永久化。
2. 正式锁下禁止任何畸形试档回写到样本入库写口与帧解析嗅探写口。
3. 畸形包只允许进入隔离区 mal_quarantine；隔离区键不得再当现行样本。
4. 同键双口抢回写由 write_lease 串行：后到者直接拒，两边互不覆盖。
5. 同一键只能有一种现行结局：可推进（现行样本）或隔离（畸形），禁并写。

热路径只打主键/索引查询，不做全表扫描，保证高频聚合压测下吞吐不塌。
"""
from __future__ import annotations

import sqlite3
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

from db import audit, connect, now_iso

MAL_STATUSES = ("坏魔数", "截断", "越界", "失败")
MAL_KIND_HINTS = ("畸形", "坏魔数", "截断", "越界", "炸弹", "损坏")
LEASE_TTL_SECONDS = 30.0
# 正式锁热缓存：读多写少，命中时零 SQL；落锁/清租约时主动失效
_LOCK_CACHE: dict[str, bool] = {}
_CACHE_LOCK = threading.Lock()

# 进程内吞吐/内存探针：有界环形缓冲，压测下内存稳定
_MAX_EVENTS = 2048
_events: list[tuple[float, str, str]] = []
_events_lock = threading.Lock()
_traces: list[int] = []
_traces_lock = threading.Lock()

# 进程内键级互斥：waitress 单进程多线程下保证同键双口严格串行、只许一个赢家。
# 全局写锁串行化所有 SQLite 写事务，避免多线程 BEGIN IMMEDIATE 争锁退避压塌吞吐。
_KEY_LOCKS: dict[str, threading.Lock] = {}
_KEY_LOCKS_GUARD = threading.Lock()
_KEY_LOCKS_CAP = 2048
_GLOBAL_WRITE_LOCK = threading.Lock()


def _key_lock(lock_key: str) -> threading.Lock:
    with _KEY_LOCKS_GUARD:
        lk = _KEY_LOCKS.get(lock_key)
        if lk is None:
            if len(_KEY_LOCKS) >= _KEY_LOCKS_CAP:
                # 仅淘汰当前无争用的锁；全部在用则放行新建（单个 Lock 开销极小，不阻断热路径）
                for k, old in list(_KEY_LOCKS.items()):
                    if not old.locked():
                        del _KEY_LOCKS[k]
                        break
            lk = threading.Lock()
            _KEY_LOCKS[lock_key] = lk
        return lk


@contextmanager
def _write_tx() -> Iterator[sqlite3.Connection]:
    """管理类写事务：单写连接 + 全局写锁，自动 BEGIN/提交/回滚。"""
    from db import write_connect
    _GLOBAL_WRITE_LOCK.acquire()
    conn = write_connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        _GLOBAL_WRITE_LOCK.release()


class FormalWriteError(PermissionError):
    """门闩拒绝写入，HTTP 层映射为 409。"""

    def __init__(self, reason: str, code: str = "formal_locked"):
        super().__init__(reason)
        self.reason = reason
        self.code = code


def is_malformed_status(status: str | None) -> bool:
    s = str(status or "")
    return any(m in s for m in MAL_STATUSES)


def is_malformed_kind(blob_kind: str | None) -> bool:
    k = str(blob_kind or "")
    return any(h in k for h in MAL_KIND_HINTS)


def payload_is_malformed(data: dict[str, Any]) -> bool:
    """试档畸形判定：状态命中畸形态，或字节种类标注畸形/炸弹等。"""
    return is_malformed_status(data.get("status")) or is_malformed_kind(data.get("blob_kind"))


def invalidate_cache(lock_key: str | None = None) -> None:
    with _CACHE_LOCK:
        if lock_key is None:
            _LOCK_CACHE.clear()
        else:
            _LOCK_CACHE.pop(str(lock_key), None)


def lock_is_formal(lock_key: str) -> bool:
    """正式锁判定。命中缓存零 SQL；未命中走主键点查。"""
    key = str(lock_key)
    with _CACHE_LOCK:
        cached = _LOCK_CACHE.get(key)
    if cached is not None:
        return cached
    with connect() as conn:
        row = conn.execute(
            "SELECT 1 FROM formal_lock WHERE lock_key=? AND status='正式' LIMIT 1", (key,)
        ).fetchone()
    formal = row is not None
    with _CACHE_LOCK:
        _LOCK_CACHE[key] = formal
    return formal


def acquire_formal_lock(lock_key: str, rpt_no: str, actor: str) -> dict[str, Any]:
    """对抗册升正式：永久落锁。已锁则幂等返回，不允许任何降级。"""
    key = str(lock_key)
    ts = now_iso()
    with _write_tx() as conn:
        existing = conn.execute(
            "SELECT * FROM formal_lock WHERE lock_key=?", (key,)
        ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO formal_lock(lock_key, rpt_no, status, actor, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?)",
                (key, str(rpt_no or ""), "正式", actor, ts, ts),
            )
        elif existing["status"] != "正式":
            conn.execute(
                "UPDATE formal_lock SET status='正式', rpt_no=?, actor=?, updated_at=? WHERE lock_key=?",
                (str(rpt_no or ""), actor, ts, key),
            )
        row = conn.execute("SELECT * FROM formal_lock WHERE lock_key=?", (key,)).fetchone()
        out = dict(row)
    invalidate_cache(key)
    audit("formal_lock", 0, "lock", f"正式对抗册落锁 key={key} rpt={rpt_no}", actor)
    return out


def list_formal_locks() -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM formal_lock ORDER BY updated_at DESC").fetchall()
    return [dict(r) for r in rows]


def chain_keys_for_report(rpt_no: str, conn=None) -> list[str]:
    """沿 报告→核验→归档→解压→帧→样本 解析出同链全部写口键（rpt_no 与 sample_tag）。"""
    own = connect() if conn is None else conn
    try:
        rpt = own.execute(
            "SELECT rpt_no, chk_no FROM fight_report WHERE rpt_no=?", (str(rpt_no),)
        ).fetchone()
        keys: list[str] = [str(rpt_no)]
        if rpt is None:
            return keys
        chk_no = rpt["chk_no"]
        chk = own.execute(
            "SELECT arc_no FROM checksum_verify WHERE chk_no=?", (chk_no,)
        ).fetchone()
        if chk is None:
            return keys
        arc = own.execute(
            "SELECT job_no FROM archive_expand WHERE arc_no=?", (chk["arc_no"],)
        ).fetchone()
        if arc is None:
            return keys
        job = own.execute(
            "SELECT frame_no FROM inflate_job WHERE job_no=?", (arc["job_no"],)
        ).fetchone()
        if job is None:
            return keys
        for fr in own.execute(
            "SELECT DISTINCT sample_tag FROM frame_parse WHERE frame_no=?", (job["frame_no"],)
        ).fetchall():
            tag = str(fr["sample_tag"] or "")
            if tag and tag not in keys:
                keys.append(tag)
        return keys
    finally:
        if conn is None:
            own.close()


def promote_report_formal(rpt_no: str, actor: str) -> list[dict[str, Any]]:
    """对抗册升正式：同链所有键永久落锁。"""
    with _write_tx() as conn:
        keys = chain_keys_for_report(rpt_no, conn)
        ts = now_iso()
        for key in keys:
            existing = conn.execute(
                "SELECT 1 FROM formal_lock WHERE lock_key=?", (key,)
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO formal_lock(lock_key, rpt_no, status, actor, created_at, updated_at)"
                    " VALUES (?,?,?,?,?,?)",
                    (key, str(rpt_no), "正式", actor, ts, ts),
                )
    for key in keys:
        invalidate_cache(key)
        audit("formal_lock", 0, "lock", f"对抗册 {rpt_no} 升正式，键 {key} 落锁", actor)
    return list_formal_locks()


def list_quarantined(include_cleared: bool = False) -> list[dict[str, Any]]:
    sql = "SELECT * FROM mal_quarantine"
    if not include_cleared:
        sql += " WHERE cleared_at IS NULL"
    sql += " ORDER BY id DESC LIMIT 300"
    with connect() as conn:
        rows = conn.execute(sql).fetchall()
    return [dict(r) for r in rows]


def _reap_stale_leases(conn) -> None:
    cutoff = time.monotonic() - LEASE_TTL_SECONDS
    conn.execute("DELETE FROM write_lease WHERE created_mono < ?", (cutoff,))


# 拒因日志有界内存缓冲，后台批量落库：避免拦截热路径每次开写事务
_BLOCK_BUFFER: list[tuple[str, str, str, str, str]] = []
_BLOCK_BUFFER_LOCK = threading.Lock()
_BLOCK_FLUSH_THRESHOLD = 64
_FLUSHER_STARTED = False
# 标记当前线程是否正持有全局写锁：锁内禁止同步 flush（锁不可重入，否则自锁）
_IN_WRITE = threading.local()


def _in_write_tx() -> bool:
    return bool(getattr(_IN_WRITE, "held", False))


def _start_flusher() -> None:
    global _FLUSHER_STARTED
    if _FLUSHER_STARTED:
        return
    _FLUSHER_STARTED = True

    def _flush_loop() -> None:
        while True:
            time.sleep(1.0)
            try:
                flush_blocks()
            except Exception:
                pass

    t = threading.Thread(target=_flush_loop, name="block-log-flusher", daemon=True)
    t.start()


def flush_blocks() -> int:
    with _BLOCK_BUFFER_LOCK:
        pending = list(_BLOCK_BUFFER)
        del _BLOCK_BUFFER[:]
    if not pending:
        return 0
    from db import write_connect
    with _GLOBAL_WRITE_LOCK:
        conn = write_connect()
        conn.executemany(
            "INSERT INTO write_block_log(scope, lock_key, reason, actor, created_at)"
            " VALUES (?,?,?,?,?)",
            pending,
        )
    return len(pending)


def log_block(scope: str, lock_key: str, reason: str, actor: str) -> None:
    """拒因留痕 + 探针计数。入有界内存缓冲，后台批量落库，不阻塞门闩热路径。"""
    _start_flusher()
    due = False
    with _BLOCK_BUFFER_LOCK:
        _BLOCK_BUFFER.append((scope, str(lock_key or ""), reason, actor, now_iso()))
        if len(_BLOCK_BUFFER) > 4096:  # 极端情况下丢弃最旧，保持有界
            del _BLOCK_BUFFER[: len(_BLOCK_BUFFER) - 4096]
        due = len(_BLOCK_BUFFER) >= _BLOCK_FLUSH_THRESHOLD
    # 写事务内禁止同步 flush：flush 也要全局写锁，而该锁不可重入，会自锁
    if due and not _in_write_tx():
        try:
            flush_blocks()
        except Exception:
            pass
    _record("block", scope)


def _record(kind: str, scope: str) -> None:
    with _events_lock:
        _events.append((time.monotonic(), kind, scope))
        if len(_events) > _MAX_EVENTS:
            del _events[: len(_events) - _MAX_EVENTS]


def record_accepted(scope: str) -> None:
    _record("accept", scope)


def record_memory_sample(rss_bytes: int) -> None:
    with _traces_lock:
        _traces.append(int(rss_bytes))
        if len(_traces) > 512:
            del _traces[: len(_traces) - 512]


def memory_samples() -> list[int]:
    with _traces_lock:
        return list(_traces)


@contextmanager
def guarded_write(scope: str, lock_key: str, actor: str) -> Iterator[sqlite3.Connection]:
    """键级串行写上下文。

    - 进程内键锁：waitress 多线程下同键双口严格串行，后到者拿不到锁即 409，只许一个赢家；
    - BEGIN IMMEDIATE 立即拿 SQLite 写锁，兜底跨进程/跨连接并发；
    - write_lease 租约留痕同键现行写者；崩溃残留由 TTL 回收；
    - 正常提交释放，异常回滚并释放。
    """
    key = str(lock_key or "")
    key_lk = _key_lock(key)
    if not key_lk.acquire(blocking=False):
        log_block(scope, key, "双口抢回写：进程内键锁被另一写口持有", actor)
        raise FormalWriteError("双口抢回写：同键已有写口在处理，禁止覆盖", "contention")
    # 单写者串行：全局唯一写连接 + 进程写锁，杜绝多连接 WAL 写者交接的高延迟
    _GLOBAL_WRITE_LOCK.acquire()
    _IN_WRITE.held = True
    from db import write_connect
    conn = write_connect()
    try:
        try:
            conn.execute("BEGIN IMMEDIATE")
        except Exception as exc:  # 写锁争用（仅跨进程时可能）
            log_block(scope, key, f"双口抢回写：写锁争用({exc.__class__.__name__})", actor)
            raise FormalWriteError("双口抢回写：该键正被另一写口占用，请重试", "contention")
        _reap_stale_leases(conn)
        holder = conn.execute(
            "SELECT holder FROM write_lease WHERE lease_key=?", (key,)
        ).fetchone()
        if holder is not None:
            conn.execute("ROLLBACK")
            log_block(scope, key,
                      f"双口抢回写：租约被 {holder['holder']} 持有", actor)
            raise FormalWriteError("双口抢回写：同键已有写口在处理，禁止覆盖", "contention")
        conn.execute(
            "INSERT INTO write_lease(lease_key, holder, created_mono, created_at)"
            " VALUES (?,?,?,?)",
            (key, f"{scope}:{actor}", time.monotonic(), now_iso()),
        )
        yield conn
        conn.execute("DELETE FROM write_lease WHERE lease_key=?", (key,))
        conn.commit()
        record_accepted(scope)
    except FormalWriteError:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        _IN_WRITE.held = False
        _GLOBAL_WRITE_LOCK.release()
        key_lk.release()


def ensure_malformed_quarantine(actor: str = "system") -> int:
    """启动扫描：现行账册畸形包收监并移出现行样本（幂等，隔离区留痕）。"""
    moved = 0
    with _write_tx() as conn:
        rows = conn.execute("SELECT * FROM sample_inbound").fetchall()
        known = {
            r["sample_tag"]
            for r in conn.execute("SELECT DISTINCT sample_tag FROM mal_quarantine").fetchall()
        }
        for r in rows:
            d = dict(r)
            if not payload_is_malformed(d):
                continue
            if d["sample_tag"] not in known:
                conn.execute(
                    "INSERT INTO mal_quarantine(sample_tag, blob_kind, size_bytes, fixture_path,"
                    " reason, origin_table, origin_id, actor, created_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        d["sample_tag"], d.get("blob_kind"), d.get("size_bytes"),
                        d.get("fixture_path"), "启动扫描：现行账册畸形包收监",
                        "sample_inbound", d.get("id"), actor, now_iso(),
                    ),
                )
                known.add(d["sample_tag"])
                moved += 1
            # 畸形包不得再当现行样本：从现行账册移除，隔离区保留全量痕迹
            conn.execute("DELETE FROM sample_inbound WHERE id=?", (d["id"],))
    return moved


def _blocked_reason(conn, scope: str, key: str, data: dict[str, Any], actor: str) -> str | None:
    malformed = payload_is_malformed(data)
    formal = conn.execute(
        "SELECT 1 FROM formal_lock WHERE lock_key=? AND status='正式' LIMIT 1", (key,)
    ).fetchone()
    if formal is not None:
        return "正式对抗册已落锁：禁止回写畸形试档" if malformed else "正式对抗册已落锁：该键写口冻结"
    if conn.execute(
        "SELECT 1 FROM mal_quarantine WHERE sample_tag=? LIMIT 1", (key,)
    ).fetchone() is not None:
        return "畸形包已隔离清理：该键禁止再点入库"
    if malformed:
        return "畸形试档不得进入现行样本，只能入隔离区"
    return None


def reject_if_blocked_locked(conn, scope: str, lock_key: str, data: dict[str, Any], actor: str) -> None:
    """租约事务内二次确认，挡住检查与拿租约之间的状态翻转。"""
    key = str(lock_key or "")
    reason = _blocked_reason(conn, scope, key, data, actor)
    if reason:
        log_block(scope, key, reason, actor)
        code = "formal_locked" if "正式" in reason else (
            "quarantined" if "隔离清理" in reason else "malformed_quarantine_only")
        raise FormalWriteError(reason, code)


def precheck_fast(scope: str, lock_key: str, data: dict[str, Any], actor: str) -> None:
    """热路径快速前置：正式锁命中进程缓存即拒（零 SQL）；其余判定留到键锁事务内。"""
    key = str(lock_key or "")
    with _CACHE_LOCK:
        cached = _LOCK_CACHE.get(key)
    if cached and payload_is_malformed(data):
        reason = "正式对抗册已落锁：禁止回写畸形试档"
        log_block(scope, key, reason, actor)
        raise FormalWriteError(reason, "formal_locked_malformed")
    if cached:
        reason = "正式对抗册已落锁：该键写口冻结"
        log_block(scope, key, reason, actor)
        raise FormalWriteError(reason, "formal_locked")


def block_log(limit: int = 100) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute(
            "SELECT * FROM write_block_log ORDER BY id DESC LIMIT ?", (int(limit),)
        ).fetchall()
    return [dict(r) for r in rows]


def metrics_snapshot() -> dict[str, Any]:
    """吞吐/内存探针快照（有界缓冲，压测下内存稳定）。"""
    now = time.monotonic()
    window = 60.0
    with _events_lock:
        recent = [e for e in _events if now - e[0] <= window]
        total_accept = sum(1 for _, k, _ in _events if k == "accept")
        total_block = sum(1 for _, k, _ in _events if k == "block")
    accepts = [t for t, k, _ in recent if k == "accept"]
    blocks = [t for t, k, _ in recent if k == "block"]
    if len(accepts) > 1:
        span = max(accepts) - min(accepts)
        throughput = round(len(accepts) / span, 3)
    else:
        # 单笔或无样本时不臆造吞吐，显式归零
        throughput = 0.0
    rss = _current_rss()
    if rss:
        record_memory_sample(rss)
    samples = memory_samples()
    return {
        "window_seconds": window,
        "accepted_window": len(accepts),
        "blocked_window": len(blocks),
        "accepted_throughput_per_s": throughput,
        "accepted_total": total_accept,
        "blocked_total": total_block,
        "event_buffer_cap": _MAX_EVENTS,
        "event_buffer_len": len(_events),
        "rss_bytes_now": rss,
        "rss_samples": len(samples),
        "rss_min": min(samples) if samples else None,
        "rss_max": max(samples) if samples else None,
        "rss_growth_bytes": (max(samples) - min(samples)) if len(samples) > 1 else 0,
        "memory_stable": (max(samples) - min(samples)) < 32 * 1024 * 1024 if len(samples) > 1 else True,
    }


def _current_rss() -> int:
    try:
        with open("/proc/self/statm", "r", encoding="utf-8") as fh:
            pages = int(fh.read().split()[1])
        return pages * 4096
    except Exception:
        return 0
