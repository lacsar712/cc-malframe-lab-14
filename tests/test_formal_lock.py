# -*- coding: utf-8 -*-
"""正式锁门闩专项：失败测甲/乙、争用、唯一结局、回涨拦截。

门闩模块持有进程级单例（写连接/锁/缓存），故每个用例在独立子进程 + 临时库中运行，
避免跨用例状态污染。断言在子进程内完成，失败以非零退出码上抛。
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap

BACKEND = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend")


def _run(tmp_path, body: str) -> None:
    script = textwrap.dedent(body)
    env = dict(os.environ)
    env["MALFRAME_DATA"] = str(tmp_path)
    env["MALFRAME_SYNC"] = "NORMAL"
    env["PYTHONPATH"] = BACKEND
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, "-c", script], env=env, capture_output=True, text=True, timeout=120
    )
    assert proc.returncode == 0, f"subprocess failed\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_malformed_never_enters_live_samples(tmp_path):
    _run(tmp_path, """
        import http_core
        http_core.boot()
        from services import formal_lock as fl, samples_svc
        try:
            samples_svc.create_item({'sample_tag':'SMP-EVIL','blob_kind':'畸形流','size_bytes':4,
                'fixture_path':'/tmp/b','status':'坏魔数'}, 'admin')
            raise SystemExit('malformed leaked into live table')
        except fl.FormalWriteError as e:
            assert e.code == 'malformed_quarantine_only'
        assert all(r['sample_tag'] != 'SMP-EVIL' for r in samples_svc.list_items())
    """)


def test_failure_a_formal_lock_blocks_malformed_rewrite(tmp_path):
    _run(tmp_path, """
        import http_core
        http_core.boot()
        from services import formal_lock as fl, samples_svc, frames_svc
        samples_svc.create_item({'sample_tag':'SMP-C','blob_kind':'原始流','size_bytes':8,
            'fixture_path':'/tmp/f','status':'草稿'}, 'admin')
        fl.acquire_formal_lock('SMP-C','RPT-1','admin')
        try:
            samples_svc.create_item({'sample_tag':'SMP-C','blob_kind':'畸形流','size_bytes':4,
                'fixture_path':'/tmp/b','status':'坏魔数'}, 'admin')
            raise SystemExit('sample-side rewrite leaked')
        except fl.FormalWriteError as e:
            assert '正式' in e.reason
        try:
            frames_svc.create_item({'frame_no':'FRM-BAD','sample_tag':'SMP-C','magic_hex':'00',
                'payload_len':1,'status':'截断'}, 'admin')
            raise SystemExit('frame-side rewrite leaked')
        except fl.FormalWriteError:
            pass
    """)


def test_failure_b_sniff_policy_no_fake_green(tmp_path):
    _run(tmp_path, """
        import http_core
        http_core.boot()
        from services import formal_lock as fl, samples_svc, frames_svc, mal_gate
        samples_svc.create_item({'sample_tag':'SMP-C','blob_kind':'原始流','size_bytes':8,
            'fixture_path':'/tmp/f','status':'草稿'}, 'admin')
        frames_svc.create_item({'frame_no':'FRM-C','sample_tag':'SMP-C','magic_hex':'4d463031',
            'payload_len':3,'status':'正式'}, 'admin')
        fl.acquire_formal_lock('SMP-C','RPT-1','admin')
        try:
            frames_svc.create_item({'frame_no':'FRM-BAD','sample_tag':'SMP-C','magic_hex':'00',
                'payload_len':1,'status':'截断'}, 'admin')
            raise SystemExit('locked frame insert leaked')
        except fl.FormalWriteError:
            pass
        sp = mal_gate.sniff_policy()
        assert sp['fake_green_count'] == 0
        assert all(r['lamp'] != 'green' for r in sp['rows'] if r['formal_locked'])
    """)


def test_contention_single_winner(tmp_path):
    _run(tmp_path, """
        import threading, http_core
        http_core.boot()
        from services import formal_lock as fl, samples_svc, frames_svc
        barrier = threading.Barrier(6)
        winners = []
        def race(i, svc, payload):
            barrier.wait()
            try:
                svc.create_item(payload, 'admin'); winners.append(i)
            except fl.FormalWriteError as e:
                assert e.code == 'contention'
        ts = [threading.Thread(target=race, args=(i, samples_svc,
                {'sample_tag':'SMP-RACE','blob_kind':'原始流','size_bytes':1,
                 'fixture_path':'/tmp/r','status':'草稿'})) for i in range(3)]
        ts += [threading.Thread(target=race, args=(i, frames_svc,
                {'frame_no':f'FRM-R{i}','sample_tag':'SMP-RACE','magic_hex':'4d',
                 'payload_len':1,'status':'草稿'})) for i in range(3,6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        assert len(winners) == 1, winners
    """)


def test_quarantine_then_rebound_rejected(tmp_path):
    _run(tmp_path, """
        import http_core
        http_core.boot()
        from services import formal_lock as fl, samples_svc, mal_gate
        from db import connect
        with connect() as conn:
            conn.execute(
                "INSERT INTO sample_inbound(sample_tag,blob_kind,size_bytes,fixture_path,"
                "status,note,actor,created_at,updated_at) VALUES('SMP-DIRTY','畸形流',4,'/tmp/d',"
                "'坏魔数','x','admin',datetime('now'),datetime('now'))")
            conn.commit()
        dirty = next(r for r in samples_svc.list_items() if r['sample_tag'] == 'SMP-DIRTY')
        samples_svc.quarantine_malformed(dirty['id'], 'admin')
        try:
            samples_svc.create_item({'sample_tag':'SMP-DIRTY','blob_kind':'原始流','size_bytes':4,
                'fixture_path':'/tmp/d2','status':'草稿'}, 'admin')
            raise SystemExit('rebound after quarantine leaked')
        except fl.FormalWriteError as e:
            assert e.code == 'quarantined'
        recon = mal_gate.reconciliation()
        assert recon['consistent'] is True
        entry = next(e for e in recon['entries'] if e['key'] == 'SMP-DIRTY')
        assert entry['verdict'] == '隔离' and entry['lamp'] == 'red'
        assert entry['badges_consistent'] is True
    """)


def test_formal_lock_is_permanent(tmp_path):
    _run(tmp_path, """
        import http_core
        http_core.boot()
        from services import formal_lock as fl, samples_svc
        samples_svc.create_item({'sample_tag':'SMP-P','blob_kind':'原始流','size_bytes':8,
            'fixture_path':'/tmp/f','status':'草稿'}, 'admin')
        fl.acquire_formal_lock('SMP-P','RPT-P','admin')
        assert fl.lock_is_formal('SMP-P')
        try:
            samples_svc.create_item({'sample_tag':'SMP-P','blob_kind':'原始流','size_bytes':8,
                'fixture_path':'/tmp/f2','status':'草稿'}, 'admin')
            raise SystemExit('formal lock did not freeze writes')
        except fl.FormalWriteError:
            pass
    """)
