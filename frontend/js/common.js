window.MF = {
  tokenKey: "malframe_token",
  getToken() { try { return sessionStorage.getItem(this.tokenKey) || ""; } catch (_) { return ""; } },
  setToken(token) {
    try {
      if (token) sessionStorage.setItem(this.tokenKey, token);
      else sessionStorage.removeItem(this.tokenKey);
    } catch (_) {}
  },
  headers(extra) {
    const h = Object.assign({}, extra || {});
    const token = this.getToken();
    if (token) h["X-Malframe-Token"] = token;
    return h;
  },
  wireChrome() {
    const btn = document.getElementById("btn-logout");
    if (btn && !btn.dataset.bound) {
      btn.dataset.bound = "1";
      btn.onclick = async () => {
        try { await this.post("/api/logout", {}); } catch (_) {}
        this.setToken("");
        location.href = "/login";
      };
    }
    document.querySelectorAll("nav.mf-bottom a").forEach((a) => {
      if (location.pathname.endsWith(a.getAttribute("href"))) a.classList.add("active");
    });
  },
  chipForStatus(st) {
    const s = String(st || "");
    if (["失败", "截断", "坏魔数", "越界"].some((x) => s.includes(x))) return '<span class="chip warn">' + s + "</span>";
    if (["正式", "已签发", "已完成"].some((x) => s.includes(x))) return '<span class="chip ok">' + s + "</span>";
    return '<span class="chip">' + s + "</span>";
  },
  lamp(lamp, text) {
    const cls = lamp === "green" ? "lamp green" : lamp === "red" ? "lamp red" : "lamp muted";
    return '<span class="' + cls + '">' + (text || lamp) + "</span>";
  },
  renderGuard(el, guard) {
    if (!el || !guard) return;
    const m = guard.metrics || {};
    const locks = (guard.formal_locks || []).map(l =>
      '<tr><td>' + l.lock_key + '</td><td>' + this.chipForStatus(l.status) + '</td><td>' + (l.rpt_no || "") +
      '</td><td>' + (l.actor || "") + '</td><td>' + (l.updated_at || "") + "</td></tr>").join("");
    const q = (guard.quarantined || []).map(r =>
      '<tr><td>' + r.sample_tag + '</td><td>' + (r.blob_kind || "") + '</td><td class="warn-ink">' +
      (r.reason || "") + '</td><td>' + (r.created_at || "") + "</td></tr>").join("");
    const blocks = (guard.blocks || []).slice(0, 12).map(b =>
      '<tr><td>' + (b.scope || "") + '</td><td>' + (b.lock_key || "") + '</td><td class="warn-ink">' +
      (b.reason || "") + '</td><td>' + (b.created_at || "") + "</td></tr>").join("");
    el.innerHTML =
      '<div class="guard-metrics">' +
        this.lamp(m.memory_stable ? "green" : "red", "内存" + (m.memory_stable ? "稳定" : "塌陷")) +
        this.lamp("green", "吞吐 " + (m.accepted_throughput_per_s || 0) + " 笔/秒") +
        '<span class="chip">窗口放行 ' + (m.accepted_window || 0) + '</span>' +
        '<span class="chip warn">窗口拦截 ' + (m.blocked_window || 0) + '</span>' +
        '<span class="chip">RSS 增长 ' + Math.round((m.rss_growth_bytes || 0) / 1024 / 1024) + ' MiB</span>' +
        '<span class="chip">事件缓冲 ' + (m.event_buffer_len || 0) + "/" + (m.event_buffer_cap || 0) + '</span>' +
      '</div>' +
      '<h3 class="guard-h">正式锁（永久，禁降级） · ' + (guard.formal_lock_count || 0) + '</h3>' +
      '<table><thead><tr><th>锁键</th><th>状态</th><th>对抗册</th><th>落锁人</th><th>时间</th></tr></thead><tbody>' +
      (locks || '<tr><td colspan="5" class="muted">暂无正式锁</td></tr>') + '</tbody></table>' +
      '<h3 class="guard-h">畸形隔离区（清理后禁再入库） · ' + (guard.quarantined_count || 0) + '</h3>' +
      '<table><thead><tr><th>样本标号</th><th>字节种类</th><th>拒因</th><th>隔离时间</th></tr></thead><tbody>' +
      (q || '<tr><td colspan="4" class="muted">暂无隔离包</td></tr>') + '</tbody></table>' +
      '<h3 class="guard-h">入库拒因（最新）</h3>' +
      '<table><thead><tr><th>写口</th><th>键</th><th>原因</th><th>时间</th></tr></thead><tbody>' +
      (blocks || '<tr><td colspan="4" class="muted">暂无拦截</td></tr>') + '</tbody></table>';
  },
  renderReconciliation(el, recon) {
    if (!el || !recon) return;
    const head = this.lamp(recon.consistent ? "green" : "red",
      recon.consistent ? "三方账实一致" : "账实不一致") +
      ' <span class="muted">' + (recon.title || "") + "</span>";
    const rows = (recon.entries || []).map(e =>
      '<tr><td>' + e.key + '</td><td>' + this.lamp(e.lamp, e.verdict) + '</td><td>' +
      (e.formal_locked ? this.chipForStatus("正式") : '<span class="muted">—</span>') + '</td><td>' +
      (e.quarantined ? '<span class="chip warn">已隔离</span>' : '<span class="muted">—</span>') + '</td><td>' +
      e.sample_rows + "</td><td>" + e.frame_rows + "</td></tr>").join("");
    const mm = (recon.mismatches || []).map(x =>
      '<li class="warn-ink">' + x.key + " · " + x.kind + "（" + x.page + "）</li>").join("");
    el.innerHTML = head +
      '<table><thead><tr><th>键</th><th>唯一结局</th><th>正式锁</th><th>隔离</th><th>样本行</th><th>帧行</th></tr></thead><tbody>' +
      rows + "</tbody></table>" +
      (mm ? '<ul class="recon-mismatch">' + mm + "</ul>" : '<p class="muted">无对账偏差</p>');
  },
  renderSniffPolicy(el, sp) {
    if (!el || !sp) return;
    const rows = (sp.rows || []).map(r =>
      '<tr><td>' + (r.frame_no || "") + '</td><td>' + (r.sample_tag || "") + '</td><td>' +
      this.chipForStatus(r.status) + '</td><td>' + this.lamp(r.lamp, r.admissible ? "可入帧" : "禁止") +
      '</td><td class="' + (r.reject_reason ? "warn-ink" : "muted") + '">' + (r.reject_reason || "—") + "</td></tr>").join("");
    el.innerHTML =
      this.lamp(sp.fake_green_count === 0 ? "green" : "red",
        "假绿 " + sp.fake_green_count + " 处") +
      ' <span class="muted">' + (sp.rule || "") + "</span>" +
      '<table><thead><tr><th>帧号</th><th>样本键</th><th>状态</th><th>嗅探灯</th><th>拒因</th></tr></thead><tbody>' +
      (rows || '<tr><td colspan="5" class="muted">暂无帧</td></tr>') + "</tbody></table>";
  },
  async boot(title) {
    this.wireChrome();
    let me = null;
    try { me = await this.get("/api/me"); } catch (_) { me = null; }
    if (!me || !me.user) { location.href = "/login"; return; }
    const banner = document.getElementById("session-banner");
    if (banner) banner.textContent = me.user.username + " · " + me.user.role + (title ? " · " + title : "");
    if (me.user.role !== "dispatcher") {
      document.querySelectorAll("[data-write-only]").forEach((el) => {
        el.style.opacity = .5;
        el.querySelectorAll("input,button,select,textarea").forEach(i => i.disabled = true);
      });
    }
    this.renderChainHint();
  },
  renderChainHint() {
    const box = document.getElementById("triage-hint");
    if (!box) return;
    this.get("/api/gate/triage").then((data) => {
      if (!data.items || !data.items.length) {
        box.innerHTML = '<span class="chip ok">当前无阻断提示</span>';
        return;
      }
      box.innerHTML = "<p class=\"muted\">共 " + data.count + " 条</p><ul>" +
        data.items.slice(0, 12).map(i => "<li>" + this.chipForStatus(i.kind) + " " + i.ref + " · " + i.text + "</li>").join("") +
        "</ul>";
    }).catch((e) => { box.textContent = e.message || String(e); });
  },
  renderReadiness(el, readiness) {
    if (!el || !readiness) return;
    el.innerHTML = "<p>" + (readiness.summary_zh || "") + "</p>" + (readiness.checks || []).map(c =>
      '<div class="chip ' + (c.ok ? "ok" : "warn") + '">' + c.title + ": " + (c.ok ? "可继续" : "阻断") + '</div> <span class="muted">' + c.detail + "</span><br/>"
    ).join("");
  },
  async get(url) {
    const r = await fetch(url, { credentials: "same-origin", headers: this.headers() });
    if (r.status === 401) { this.setToken(""); location.href = "/login"; throw new Error("未登录"); }
    return r.json();
  },
  async post(url, body) {
    const r = await fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: this.headers({ "Content-Type": "application/json" }),
      body: JSON.stringify(body || {})
    });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || data.reason || ("HTTP " + r.status));
    return data;
  },
  async api(method, url, body) {
    if (method === "GET") return this.get(url);
    const data = await this.post(url, body);
    if (data.token) this.setToken(data.token);
    return data;
  },
  renderTable(el, rows, prefer) {
    if (!el) return;
    if (!rows || !rows.length) { el.innerHTML = "<p class=\"muted\">暂无数据</p>"; return; }
    const keys = prefer && prefer.length ? [...new Set([...prefer, ...Object.keys(rows[0])])] : Object.keys(rows[0]);
    el.innerHTML = "<table><thead><tr>" + keys.map(k => "<th>" + k + "</th>").join("") + "</tr></thead><tbody>" +
      rows.map(r => "<tr>" + keys.map(k => {
        if (k === "status") return "<td>" + MF.chipForStatus(r[k]) + "</td>";
        return "<td>" + (r[k] ?? "") + "</td>";
      }).join("") + "</tr>").join("") + "</tbody></table>";
  },
  flash(msg, err) {
    const bar = document.getElementById("flash-bar");
    if (!bar) { alert(msg); return; }
    bar.classList.remove("hidden");
    bar.classList.toggle("err", !!err);
    bar.textContent = String(msg && msg.message ? msg.message : msg);
  }
};
MF.wireChrome();
