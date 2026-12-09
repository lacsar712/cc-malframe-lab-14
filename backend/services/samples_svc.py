# -*- coding: utf-8 -*-
"""畸形字节流对抗编解码台 · 样本入库。

正式对抗册下本写口冻结；畸形试档一律不得写入现行账册，只能进隔离区。
"""
from __future__ import annotations
from typing import Any
from db import audit, connect, now_iso
from services.policy import validate_status
from services import formal_lock as fl


def list_items(limit: int = 200) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM sample_inbound ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_item(item_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        r = conn.execute("SELECT * FROM sample_inbound WHERE id=?", (item_id,)).fetchone()
    return dict(r) if r else None


def create_item(payload: dict[str, Any], actor: str) -> dict[str, Any]:
    data = dict(payload or {})
    data.setdefault("status", "草稿")
    data.setdefault("note", "")
    for key in ['sample_tag', 'blob_kind', 'size_bytes', 'fixture_path']:
        if data.get(key) in (None, ""):
            raise ValueError(f"{key}不能为空")
    if "size_bytes" in data and "size_bytes" != "fixture_path":
        try:
            if data["size_bytes"] not in ("", None):
                data["size_bytes"] = float(data["size_bytes"])
        except (TypeError, ValueError):
            pass
    key = str(data.get("sample_tag") or "")
    # 前置门闩：正式锁/隔离区/畸形试档，只读点查不占写事务
    fl.precheck_fast("sample_inbound", key, data, actor)
    data["created_at"] = now_iso()
    data["updated_at"] = now_iso()
    data["actor"] = actor or "system"
    cols = ['sample_tag', 'blob_kind', 'size_bytes', 'fixture_path', 'status', 'note', 'actor', 'created_at', 'updated_at']
    values = [data.get(c) for c in cols]
    ph = ", ".join("?" for _ in cols)
    # 键级租约串行：同键双口抢回写时后到者直接 409，绝不互相覆盖
    with fl.guarded_write("sample_inbound", key, actor) as conn:
        # 事务内二次确认，挡住前置检查与拿租约之间的状态翻转
        fl.reject_if_blocked_locked(conn, "sample_inbound", key, data, actor)
        cur = conn.execute(
            "INSERT INTO sample_inbound (" + ", ".join(cols) + ") VALUES (" + ph + ")",
            values,
        )
        item_id = int(cur.lastrowid)
        # 审计折叠进同一事务，整笔只 commit 一次
        conn.execute(
            "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at)"
            " VALUES (?,?,?,?,?,?)",
            ("sample_inbound", item_id, "create", "样本入库写入", actor, now_iso()),
        )
    item = get_item(item_id)
    if not item:
        raise ValueError("写入后读取失败")
    return item


def quarantine_malformed(item_id: int, actor: str, reason: str = "") -> dict[str, Any]:
    """清理结局：现行畸形包移入隔离区并从现行样本账册删除（同键唯一现行结局）。"""
    old = get_item(item_id)
    if not old:
        raise ValueError("记录不存在")
    if not fl.payload_is_malformed(old) and not reason:
        raise ValueError("仅畸形包可执行隔离清理")
    key = str(old.get("sample_tag") or "")
    with fl.guarded_write("sample_inbound", key, actor) as conn:
        row = conn.execute("SELECT * FROM sample_inbound WHERE id=?", (item_id,)).fetchone()
        if row is None:
            raise fl.FormalWriteError("记录已被其他写口处理", "contention")
        cur = conn.execute(
            "INSERT INTO mal_quarantine(sample_tag, blob_kind, size_bytes, fixture_path, reason,"
            " origin_table, origin_id, actor, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                str(row["sample_tag"]), row["blob_kind"], row["size_bytes"], row["fixture_path"],
                reason or "页面清理：畸形包移入隔离区", "sample_inbound", item_id, actor, now_iso(),
            ),
        )
        qid = int(cur.lastrowid)
        conn.execute("DELETE FROM sample_inbound WHERE id=?", (item_id,))
    audit("mal_quarantine", qid, "quarantine", f"样本边清理畸形包 tag={key}", actor)
    return {"quarantined_id": qid, "sample_tag": key}


def update_status(item_id: int, status: str, actor: str) -> dict[str, Any]:
    if not status:
        raise ValueError("状态不能为空")
    validate_status("sample_inbound", status)
    old = get_item(item_id)
    if not old:
        raise ValueError("记录不存在")
    key = str(old.get("sample_tag") or "")
    probe = dict(old)
    probe["status"] = status
    fl.precheck_fast("sample_inbound", key, probe, actor)
    with fl.guarded_write("sample_inbound", key, actor) as conn:
        fl.reject_if_blocked_locked(conn, "sample_inbound", key, probe, actor)
        conn.execute(
            "UPDATE sample_inbound SET status=?, updated_at=? WHERE id=?",
            (status, now_iso(), item_id),
        )
        conn.execute(
            "INSERT INTO audit_log(table_name, row_id, action, detail, actor, created_at)"
            " VALUES (?,?,?,?,?,?)",
            ("sample_inbound", item_id, "status",
             str(old.get("status")) + " -> " + status, actor, now_iso()),
        )
    item = get_item(item_id)
    if not item:
        raise ValueError("记录不存在")
    return item


def summarize() -> dict[str, Any]:
    rows = list_items(500)
    by: dict[str, int] = {}
    for r in rows:
        st = str(r.get("status") or "未知")
        by[st] = by.get(st, 0) + 1
    return {"title": "样本入库", "total": len(rows), "by_status": by}


def page_bundle() -> dict[str, Any]:
    return {
        "service": "samples_svc",
        "title": "样本入库",
        "table": "sample_inbound",
        "summary": summarize(),
        "fixture_previews": _fixture_previews(),
        "note": "样本入库写口服务本工序；下游联读走 mal_gate。",
        "key_field": "sample_tag",
    }


def _fixture_previews() -> list[dict[str, Any]]:
    from services.codec_core import load_fixture

    out: list[dict[str, Any]] = []
    for row in list_items(6):
        fp = row.get("fixture_path")
        if fp:
            out.append({"tag": row.get("sample_tag"), "probe": load_fixture(str(fp))})
    return out

def samp_check_01() -> str:
    """值班核对 1：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对1|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_02() -> str:
    """值班核对 2：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对2|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_03() -> str:
    """值班核对 3：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对3|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_04() -> str:
    """值班核对 4：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对4|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_05() -> str:
    """值班核对 5：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对5|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_06() -> str:
    """值班核对 6：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对6|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_07() -> str:
    """值班核对 7：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对7|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_08() -> str:
    """值班核对 8：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对8|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_09() -> str:
    """值班核对 9：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对9|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_10() -> str:
    """值班核对 10：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对10|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_11() -> str:
    """值班核对 11：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对11|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_12() -> str:
    """值班核对 12：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对12|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_13() -> str:
    """值班核对 13：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对13|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_14() -> str:
    """值班核对 14：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对14|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_15() -> str:
    """值班核对 15：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对15|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_16() -> str:
    """值班核对 16：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对16|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_17() -> str:
    """值班核对 17：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对17|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_18() -> str:
    """值班核对 18：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对18|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_19() -> str:
    """值班核对 19：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对19|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_20() -> str:
    """值班核对 20：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对20|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_21() -> str:
    """值班核对 21：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对21|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_22() -> str:
    """值班核对 22：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对22|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_23() -> str:
    """值班核对 23：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对23|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_24() -> str:
    """值班核对 24：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对24|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def samp_check_25() -> str:
    """值班核对 25：样本入库与编解码链对照。"""
    s = summarize()
    return "样本入库|核对25|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))


def samp_bundle() -> list[str]:
    return [fn() for fn in [samp_check_01, samp_check_02, samp_check_03, samp_check_04, samp_check_05, samp_check_06, samp_check_07, samp_check_08, samp_check_09, samp_check_10, samp_check_11, samp_check_12, samp_check_13, samp_check_14, samp_check_15, samp_check_16, samp_check_17, samp_check_18, samp_check_19, samp_check_20, samp_check_21, samp_check_22, samp_check_23, samp_check_24, samp_check_25]]

