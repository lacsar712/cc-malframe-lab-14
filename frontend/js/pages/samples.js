/* 畸形字节流台 · 样本入库（正式锁门闩工作台） */
(function () {
  const api = "/api/samples";
  const title = "样本入库";

  async function loadGuard() {
    const guard = await MF.get("/api/gate/guard");
    MF.renderGuard(document.getElementById("guard-box"), guard);
    const recon = await MF.get("/api/gate/reconciliation");
    MF.renderReconciliation(document.getElementById("recon-box"), recon);
  }

  async function refresh() {
    const rows = await MF.get(api);
    const items = rows.items || [];
    // 在仓数据增加“隔离清理”操作列；畸形行高亮，清理后该键禁止再入库
    const el = document.getElementById("data-table");
    if (!items.length) { el.innerHTML = '<p class="muted">暂无数据</p>'; }
    else {
      const keys = ["id", "status", "sample_tag", "blob_kind", "size_bytes", "actor", "op"];
      el.innerHTML = "<table><thead><tr>" + keys.map(k =>
        "<th>" + (k === "op" ? "操作" : k) + "</th>").join("") + "</tr></thead><tbody>" +
        items.map(r => "<tr>" + keys.map(k => {
          if (k === "status") return "<td>" + MF.chipForStatus(r[k]) + "</td>";
          if (k === "op") {
            const mal = ["失败", "截断", "坏魔数", "越界"].some(x => String(r.status || "").includes(x));
            return "<td>" + (mal
              ? '<button type="button" class="quarantine-btn" data-qid="' + r.id + '">隔离清理</button>'
              : '<span class="muted">可推进</span>') + "</td>";
          }
          return "<td>" + (r[k] ?? "") + "</td>";
        }).join("") + "</tr>").join("") + "</tbody></table>";
      el.querySelectorAll("button.quarantine-btn").forEach(btn => {
        btn.onclick = async () => {
          try {
            await MF.post(api + "/" + btn.dataset.qid + "/quarantine", { reason: "页面清理：畸形包移入隔离区" });
            MF.flash("畸形包已隔离，同键禁止再入库", false);
            await refresh(); await loadGuard();
          } catch (ex) { MF.flash(ex, true); }
        };
      });
    }
    const sum = await MF.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
  }

  function bind() {
    MF.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch(e => MF.flash(e, true));
    document.getElementById("btn-guard-refresh").onclick = () => loadGuard().catch(e => MF.flash(e, true));
    document.getElementById("action-form").onsubmit = async (e) => {
      e.preventDefault();
      try {
        const fd = new FormData(e.target);
        const body = {};
        fd.forEach((v, k) => { body[k] = v; });
        await MF.post(api, body);
        MF.flash(title + "已写入", false);
        e.target.reset();
        await refresh(); await loadGuard();
      } catch (ex) {
        // 入库拒因显式上墙：正式锁/隔离区/双口争用
        MF.flash("入库被拒：" + (ex.message || ex), true);
      }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await MF.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        MF.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { MF.flash(ex, true); }
    };
  }

  function start() {
    bind();
    setTimeout(async () => {
      try {
        await MF.boot(title);
        await Promise.all([refresh(), loadGuard()]);
      } catch (e) { MF.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
