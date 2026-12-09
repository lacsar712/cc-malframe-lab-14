# -*- coding: utf-8 -*-
"""门闩聚合压测：高频混合写（合法写/畸形拦截/争用）下吞吐与内存稳定性。

直接驱动服务层（与 HTTP 同一条门闩热路径），多线程聚合。
验收：
- 合法写吞吐不低于阈值（默认 120 笔/秒）；
- 内存 RSS 采样增长 < 32MiB，事件缓冲有界；
- 同键争用恰好一个赢家；
- 正式锁下畸形回写 0 漏网。
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import threading
import time
import tracemalloc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--threads", type=int, default=8)
    ap.add_argument("--per-thread", type=int, default=300)
    ap.add_argument("--min-throughput", type=float, default=120.0)
    args = ap.parse_args()

    tmp = tempfile.mkdtemp(prefix="mf-stress-")
    os.environ["MALFRAME_DATA"] = tmp
    import http_core  # noqa: E402

    http_core.boot()
    from services import formal_lock as fl, samples_svc, frames_svc  # noqa: E402

    # 一把正式锁，供畸形拦截路径使用
    fl.acquire_formal_lock("TAG-LOCKED", "RPT-STRESS", "admin")

    accepted = 0
    blocked = 0
    errors: list[str] = []
    stat_lock = threading.Lock()
    tracemalloc.start()
    rss_samples: list[int] = []
    race_barrier = threading.Barrier(args.threads)
    race_done = threading.Event()

    def contention_round(tid: int) -> None:
        """所有线程同键同时抢，恰好一个赢家，其余 contention。"""
        race_barrier.wait()
        try:
            samples_svc.create_item({
                "sample_tag": "TAG-RACE", "blob_kind": "原始流",
                "size_bytes": 1, "fixture_path": "/tmp/r", "status": "草稿",
            }, "admin")
        except fl.FormalWriteError as e:
            if e.code != "contention":
                with stat_lock:
                    errors.append(f"争用非contention码: {e.code}")

    def workload(tid: int) -> None:
        nonlocal accepted, blocked
        for i in range(args.per_thread):
            kind = i % 3
            try:
                if kind == 0:  # 合法样本写（唯一键，避免人为争用）
                    samples_svc.create_item({
                        "sample_tag": f"TAG-OK-{tid}-{i}", "blob_kind": "原始流",
                        "size_bytes": 8, "fixture_path": "/tmp/f", "status": "草稿",
                    }, "admin")
                elif kind == 1:  # 正式锁下畸形回写，必须拦
                    try:
                        samples_svc.create_item({
                            "sample_tag": "TAG-LOCKED", "blob_kind": "畸形流",
                            "size_bytes": 4, "fixture_path": "/tmp/b", "status": "坏魔数",
                        }, "admin")
                        with stat_lock:
                            errors.append("畸形回写漏网")
                    except fl.FormalWriteError:
                        pass
                else:  # 正式锁下嗅探挂靠畸形帧，必须拦
                    try:
                        frames_svc.create_item({
                            "frame_no": f"FRM-{tid}-{i}", "sample_tag": "TAG-LOCKED",
                            "magic_hex": "00", "payload_len": 1, "status": "截断",
                        }, "admin")
                        with stat_lock:
                            errors.append("畸形帧回写漏网")
                    except fl.FormalWriteError:
                        pass
                with stat_lock:
                    accepted += 1
            except fl.FormalWriteError:
                with stat_lock:
                    blocked += 1
            except Exception as exc:  # noqa: BLE001
                with stat_lock:
                    errors.append(f"{type(exc).__name__}: {exc}")
            if i % 25 == 0:
                rss_samples.append(fl._current_rss())
            if i == args.per_thread // 2:
                contention_round(tid)
                race_done.set()

    threads = [threading.Thread(target=workload, args=(t,)) for t in range(args.threads)]
    t0 = time.monotonic()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.monotonic() - t0
    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_ops = args.threads * args.per_thread
    throughput = total_ops / elapsed
    rss_growth = (max(rss_samples) - min(rss_samples)) if len(rss_samples) > 1 else 0
    metrics = fl.metrics_snapshot()

    # 同键争用只许一个赢家
    race_winners = 0
    from db import connect  # noqa: E402
    with connect() as conn:
        race_winners = conn.execute(
            "SELECT COUNT(*) AS c FROM sample_inbound WHERE sample_tag='TAG-RACE'"
        ).fetchone()["c"]

    print("== 门闩聚合压测 ==")
    print(f"线程={args.threads} 每线程={args.per_thread} 总操作={total_ops}")
    print(f"耗时={elapsed:.3f}s 聚合吞吐={throughput:.1f} ops/s")
    print(f"服务侧 accepted={accepted} blocked={blocked} 异常={len(errors)}")
    print(f"RSS 采样={len(rss_samples)} 增长={rss_growth/1024/1024:.2f} MiB")
    print(f"tracemalloc peak={peak/1024/1024:.2f} MiB current={current/1024/1024:.2f} MiB")
    print(f"事件缓冲长度={metrics['event_buffer_len']}/{metrics['event_buffer_cap']}")
    print(f"TAG-RACE 赢家数={race_winners}（要求=1）")
    print(f"metrics={metrics}")

    ok = (
        not errors
        and throughput >= args.min_throughput
        and rss_growth < 32 * 1024 * 1024
        and metrics["event_buffer_len"] <= metrics["event_buffer_cap"]
        and race_winners == 1
    )
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
