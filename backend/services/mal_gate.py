# -*- coding: utf-8 -*-
"""联读门闩 · 畸形字节流对抗编解码台。

账实一致原则：对抗主行、样本边、嗅探挂靠边对同一键只允许一种现行结局——
可推进（现行样本，绿灯）或隔离（畸形包，红灯），畸形徽与可进徽禁并写。
"""
from __future__ import annotations
from typing import Any
from db import connect
from services.codec_core import probe_chain
from services import formal_lock as fl


def snapshot(ref: str = "") -> dict[str, Any]:
    with connect() as conn:
        packs = {
        "samples": conn.execute("SELECT * FROM sample_inbound ORDER BY id DESC LIMIT 8").fetchall(),
        "frames": conn.execute("SELECT * FROM frame_parse ORDER BY id DESC LIMIT 8").fetchall(),
        "inflate": conn.execute("SELECT * FROM inflate_job ORDER BY id DESC LIMIT 8").fetchall(),
        "archives": conn.execute("SELECT * FROM archive_expand ORDER BY id DESC LIMIT 8").fetchall(),
        "checksums": conn.execute("SELECT * FROM checksum_verify ORDER BY id DESC LIMIT 8").fetchall(),
        "reports": conn.execute("SELECT * FROM fight_report ORDER BY id DESC LIMIT 8").fetchall(),
        "releases": conn.execute("SELECT * FROM release_sign ORDER BY id DESC LIMIT 8").fetchall(),
        }
    out = {k: [dict(r) for r in rows] for k, rows in packs.items()}
    checks = []
    for k, rows in out.items():
        ok = bool(rows)
        checks.append({
            "title": k,
            "ok": ok,
            "detail": ("已有记录" if ok else "尚无记录") + (f" · 引用={ref}" if ref else ""),
        })
    from services.rules import rules_bundle
    return {
        "ref": ref,
        "pages": out,
        "rules": rules_bundle(),
        "guard": guard_overview(),
        "reconciliation": reconciliation(),
        "sniff_policy": sniff_policy(),
        "readiness": {
            "summary_zh": "编解码链齐套概览",
            "checks": checks,
        },
    }


def triage() -> dict[str, Any]:
    items = []
    snap = snapshot()
    for c in snap["readiness"]["checks"]:
        if not c["ok"]:
            items.append({"kind": "缺册", "ref": c["title"], "text": c["detail"]})
    for slug, _, table, title, *_ in [('samples', 'samples_svc', 'sample_inbound', '样本入库', 'sample_tag', 'blob_kind', 'size_bytes', ['sample_tag', 'blob_kind', 'size_bytes', 'fixture_path']), ('frames', 'frames_svc', 'frame_parse', '魔数与帧解析', 'frame_no', 'sample_tag', 'magic_hex', ['frame_no', 'sample_tag', 'magic_hex', 'payload_len']), ('inflate', 'inflate_svc', 'inflate_job', '压缩层解压', 'job_no', 'frame_no', 'algo', ['job_no', 'frame_no', 'algo', 'ratio']), ('archives', 'archives_svc', 'archive_expand', '归档展开', 'arc_no', 'job_no', 'inner_count', ['arc_no', 'job_no', 'inner_count', 'depth']), ('checksums', 'checksums_svc', 'checksum_verify', '校验和核验', 'chk_no', 'arc_no', 'algo', ['chk_no', 'arc_no', 'expect_hex', 'got_hex']), ('reports', 'reports_svc', 'fight_report', '对抗报告', 'rpt_no', 'chk_no', 'score', ['rpt_no', 'chk_no', 'score', 'verdict']), ('releases', 'releases_svc', 'release_sign', '放行签发', 'rel_no', 'rpt_no', 'signer', ['rel_no', 'rpt_no', 'signer', 'seal'])]:
        with connect() as conn:
            bad = conn.execute(
                f"SELECT count(*) AS c FROM {table} WHERE status IN ('失败','坏魔数','截断','越界')"
            ).fetchone()["c"]
        if bad:
            items.append({"kind": "对抗未闭", "ref": title, "text": f"有{bad}条失败或畸形态"})
    from services.rules import all_rule_entries
    for e in all_rule_entries():
        if e.get("status") in {"草稿", "试解", "失败"}:
            items.append({"kind": "规则提示", "ref": e["slug"], "text": e["hint"]})
    # 三类硬红灯：甲红（正式锁下畸形回写/试档挂靠回涨）、乙红（嗅探假绿）、争用红（双口抢回写）
    recon = reconciliation()
    for mm in recon["mismatches"]:
        items.append({
            "kind": "甲红·畸形回写",
            "ref": mm["key"],
            "text": f"{mm['kind']}（页={mm['page']}）",
        })
    sp = sniff_policy()
    for fg in sp["fake_green"]:
        items.append({
            "kind": "乙红·嗅探假绿",
            "ref": fg["sample_tag"],
            "text": f"帧 {fg['frame_no']} 非法回写被对账成可入帧假绿",
        })
    for b in fl.block_log(100):
        if "抢回写" in str(b.get("reason")):
            items.append({
                "kind": "争用红·双口抢回写",
                "ref": str(b.get("lock_key") or ""),
                "text": f"{b.get('scope')}：{b.get('reason')}",
            })
    return {"count": len(items), "items": items}


def board() -> dict[str, Any]:
    t = triage()
    from services.rules import rules_bundle
    return {
        "title": "畸形字节流对抗编解码台",
        "triage": t,
        "chain": "样本入库 → 魔数帧解析 → 压缩解压 → 归档展开 → 校验核验 → 对抗报告 → 放行签发",
        "rules": rules_bundle(),
    }


def run_probe(hex_payload: str, expect: str = "") -> dict[str, Any]:
    data = bytes.fromhex(hex_payload.replace(" ", "")) if hex_payload else b""
    return probe_chain(data, expect or None)


# ---------------------------------------------------------------------------
# 账实对账 + 嗅探策略附页
# ---------------------------------------------------------------------------

def guard_overview() -> dict[str, Any]:
    """三页同显的正式锁/隔离区/拒因总览。"""
    locks = fl.list_formal_locks()
    quarantined = fl.list_quarantined()
    return {
        "formal_locks": locks,
        "formal_lock_count": len(locks),
        "quarantined": quarantined,
        "quarantined_count": len(quarantined),
        "blocks": fl.block_log(50),
        "metrics": fl.metrics_snapshot(),
        "outcome_rule": "同键唯一现行结局：可推进（现行样本）或隔离（畸形包），禁并写",
    }


def reconciliation() -> dict[str, Any]:
    """对抗主行 × 样本边 × 嗅探挂靠边三方对账。"""
    with connect() as conn:
        samples = [dict(r) for r in conn.execute("SELECT * FROM sample_inbound").fetchall()]
        frames = [dict(r) for r in conn.execute("SELECT * FROM frame_parse").fetchall()]
        reports = [dict(r) for r in conn.execute("SELECT * FROM fight_report").fetchall()]
        quarantine = {
            r["sample_tag"] for r in conn.execute(
                "SELECT DISTINCT sample_tag FROM mal_quarantine WHERE cleared_at IS NULL"
            ).fetchall()
        }
        lock_rows = [dict(r) for r in conn.execute("SELECT * FROM formal_lock").fetchall()]
    locked = {r["lock_key"] for r in lock_rows if r.get("status") == "正式"}

    keys = sorted({s["sample_tag"] for s in samples}
                  | {f["sample_tag"] for f in frames}
                  | quarantine)
    entries: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    for key in keys:
        s_rows = [s for s in samples if s["sample_tag"] == key]
        f_rows = [f for f in frames if f["sample_tag"] == key]
        sample_mal = any(fl.payload_is_malformed(s) for s in s_rows)
        frame_mal = any(fl.payload_is_malformed(f) for f in f_rows)
        is_q = key in quarantine
        is_locked = key in locked
        # 唯一结局：隔离键不得仍是现行样本；现行样本不得带畸形徽
        if is_q and s_rows:
            mismatches.append({"key": key, "kind": "隔离键仍占现行样本", "page": "samples"})
        if sample_mal and not is_q:
            mismatches.append({"key": key, "kind": "现行样本含畸形徽未隔离", "page": "samples"})
        if frame_mal and not is_q:
            mismatches.append({"key": key, "kind": "嗅探挂靠边含畸形帧未隔离", "page": "frames"})
        if is_locked and (sample_mal or frame_mal):
            mismatches.append({"key": key, "kind": "正式锁下存在畸形回写", "page": "gate"})
        if is_q:
            verdict, lamp = "隔离", "red"
        elif s_rows and not sample_mal:
            verdict, lamp = "可推进", "green"
        elif s_rows:
            verdict, lamp = "待清理", "red"
        else:
            verdict, lamp = "无现行样本", "muted"
        entries.append({
            "key": key,
            "verdict": verdict,
            "lamp": lamp,
            "formal_locked": is_locked,
            "quarantined": is_q,
            "sample_rows": len(s_rows),
            "frame_rows": len(f_rows),
            "sample_malformed": sample_mal,
            "frame_malformed": frame_mal,
            # 同键禁并写：隔离与可推进互斥
            "badges_consistent": not (is_q and verdict == "可推进"),
        })
    formal_reports = [r["rpt_no"] for r in reports if str(r.get("status")) == "正式"]
    consistent = not mismatches
    return {
        "title": "三方账实对账（对抗册 × 样本边 × 嗅探挂靠边）",
        "consistent": consistent,
        "formal_report_rows": formal_reports,
        "formal_lock_keys": sorted(locked),
        "shadow_malformed_present": any(
            e["sample_malformed"] or e["frame_malformed"] for e in entries
        ),
        "entries": entries,
        "mismatches": mismatches,
    }


def sniff_policy() -> dict[str, Any]:
    """嗅探策略附页：非法回写永远渲染为红，绝不出可入帧假绿。"""
    recon = reconciliation()
    with connect() as conn:
        frames = [dict(r) for r in conn.execute(
            "SELECT * FROM frame_parse ORDER BY id DESC LIMIT 200").fetchall()]
        quarantine = {
            r["sample_tag"] for r in conn.execute(
                "SELECT DISTINCT sample_tag FROM mal_quarantine WHERE cleared_at IS NULL"
            ).fetchall()
        }
    rows = []
    fake_green = []
    for f in frames:
        tag = str(f.get("sample_tag") or "")
        malformed = fl.payload_is_malformed(f)
        locked = fl.lock_is_formal(tag)
        # 可入帧绿的唯一条件：非畸形、非隔离、非正式锁冻结
        admissible = (not malformed) and (tag not in quarantine) and (not locked)
        lamp = "green" if admissible else "red"
        rows.append({
            "frame_no": f.get("frame_no"),
            "sample_tag": tag,
            "status": f.get("status"),
            "malformed": malformed,
            "quarantined": tag in quarantine,
            "formal_locked": locked,
            "admissible": admissible,
            "lamp": lamp,
            "reject_reason": "" if admissible else _reject_reason(malformed, tag in quarantine, locked),
        })
        # 失败测乙防线：任何畸形/隔离/锁冻结帧被标可入帧即记假绿
        if (malformed or tag in quarantine or locked) and admissible:
            fake_green.append({"frame_no": f.get("frame_no"), "sample_tag": tag})
    return {
        "title": "帧解析嗅探策略附页",
        "rows": rows,
        "fake_green": fake_green,
        "fake_green_count": len(fake_green),
        "rule": "畸形/隔离/正式锁帧一律红灯，禁止渲染可入帧假绿",
        "recon_consistent": recon["consistent"],
    }


def _reject_reason(malformed: bool, quarantined: bool, locked: bool) -> str:
    if locked:
        return "正式对抗册已落锁：写口冻结"
    if quarantined:
        return "畸形包已隔离清理：禁止再点入库"
    if malformed:
        return "畸形试档：只能入隔离区，不得作现行样本"
    return "策略拒绝"
