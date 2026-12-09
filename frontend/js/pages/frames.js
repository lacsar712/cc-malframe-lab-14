/* 畸形字节流台 · 魔数与帧解析（嗅探挂靠边，正式锁门闩） */
(function () {
  const api = "/api/frames";
  const title = "魔数与帧解析";
  async function loadGuard() {
    const guard = await MF.get("/api/gate/guard");
    MF.renderGuard(document.getElementById("guard-box"), guard);
    const sp = await MF.get("/api/gate/sniff-policy");
    MF.renderSniffPolicy(document.getElementById("sniff-box"), sp);
  }
  async function refresh() {
    const rows = await MF.get(api);
    MF.renderTable(document.getElementById("data-table"), rows.items || [], ["id", "status", "frame_no"]);
    const sum = await MF.get(api + "/summary");
    document.getElementById("summary-box").textContent = JSON.stringify(sum, null, 2);
  }
  function bind() {
    MF.wireChrome();
    document.getElementById("btn-refresh").onclick = () => refresh().catch((e) => MF.flash(e, true));
    const gr = document.getElementById("btn-guard-refresh");
    if (gr) gr.onclick = () => loadGuard().catch((e) => MF.flash(e, true));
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
      } catch (ex) { MF.flash("回写被拒：" + (ex.message || ex), true); }
    };
    document.getElementById("btn-cross").onclick = async () => {
      try {
        const ref = document.getElementById("cross-ref").value.trim();
        const out = await MF.get("/api/gate/snapshot?ref=" + encodeURIComponent(ref));
        document.getElementById("cross-out").textContent = JSON.stringify(out, null, 2);
        MF.renderReadiness(document.getElementById("readiness-box"), out.readiness);
      } catch (ex) { MF.flash(ex, true); }
    };

    const bp = document.getElementById("btn-probe");
    if (bp) bp.onclick = async () => {
      try {
        const hex = document.getElementById("probe-hex").value.trim();
        const out = await MF.post("/api/codec/parse_frame", { hex });
        document.getElementById("probe-out").textContent = JSON.stringify(out, null, 2);
      } catch (ex) { MF.flash(ex, true); }
    };
  }
  function start() {
    bind();
    setTimeout(async () => {
      try {
        await MF.boot(title);
        await Promise.all([refresh(), loadGuard()]);
      }
      catch (e) { MF.flash(e, true); }
    }, 50);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
