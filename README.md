# cc-malframe-lab

畸形字节流对抗编解码台（系统与存储垂类）基线脚手架。

- 栈：Flask 3.0.3 + Waitress + 多页 HTML + SQLite
- 登录：admin / admin123（只读账号 observer / admin123）
- 端口：15000
- 主链：样本入库 → 魔数帧解析 → 压缩解压 → 归档展开 → 校验核验 → 对抗报告 → 放行签发

## 正式锁门闩（formal_lock）

对抗册升正式即对同链所有键落**永久正式锁**，钉死唯一现行结局：

- 正式对抗册禁止回写畸形试档（样本入库写口、帧解析嗅探写口同锁，HTTP 409 + 拒因码）。
- 畸形包只进隔离区 `mal_quarantine`，不进现行样本账册；隔离键再点入库一律拒（回涨即失败）。
- 同键双口抢回写：进程键锁 + 全局单写连接 + SQLite 租约三重串行，恰好一个赢家，互不覆盖。
- 嗅探策略附页对畸形/隔离/正式锁帧只亮红灯，假绿（fake green）计数恒为 0。
- 三方账实对账（对抗册 × 样本边 × 嗅探挂靠边）：同键只允许「可推进」或「隔离」一种结局，徽标禁并写。
- 拒因落 `write_block_log`；吞吐/内存探针在 `/api/gate/metrics` 与三页「吞吐内存指示」可见。

## 性能与压测

写路径走全局唯一写连接（`write_connect`）+ 进程写锁，规避多连接 WAL 写者交接的高延迟；
拒因日志后台批量落库，事件/内存缓冲均有界，高频聚合下内存稳定。

```bash
# 聚合压测：混合合法写/畸形拦截/双口争用，校验吞吐与内存
python tests/stress_formal_lock.py --threads 8 --per-thread 400 --min-throughput 500
```

- `MALFRAME_SYNC`：SQLite 同步级别，默认 `NORMAL`（WAL 下安全）；慢盘环境可设 `OFF` 换吞吐（仅断电丢已提交数据）。

```powershell
cd claude-workspace/cc-malframe-lab
docker compose up -d --build
```

自检：

```powershell
python ../scripts/_baseline_thickness.py cc-malframe-lab
python ../scripts/_smoke_lab_access.py --dir .
```
