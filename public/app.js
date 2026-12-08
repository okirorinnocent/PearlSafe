(() => {
  "use strict";
  const cfg = window.GUARDUG || {};
  const sb = window.supabase.createClient(cfg.SUPABASE_URL, cfg.SUPABASE_ANON_KEY);
  const $ = (s) => document.querySelector(s);

  // Build DOM safely. Scan data comes from third-party websites (server headers etc.),
  // so it is NEVER inserted as HTML - only as text nodes.
  function el(tag, props = {}, ...kids) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null) continue;
      if (k === "class") e.className = v;
      else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v);
    }
    for (const kid of kids.flat()) if (kid != null) e.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return e;
  }
  const pill = (sev) => el("span", { class: "pill sev-" + sev }, sev.toUpperCase());

  function banner(msg) {
    const b = $("#banner");
    b.textContent = msg || "";
    b.classList.toggle("hidden", !msg);
  }

  async function token() {
    const { data } = await sb.auth.getSession();
    return data.session ? data.session.access_token : null;
  }

  async function api(path, { method = "GET", body, raw = false } = {}) {
    const t = await token();
    if (!t) throw new Error("Please sign in again.");
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 130000);
    try {
      const res = await fetch(path, {
        method, signal: ctrl.signal,
        headers: { Authorization: "Bearer " + t, ...(body ? { "Content-Type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      if (!res.ok) {
        let msg = "Request failed (" + res.status + ")";
        try { msg = (await res.json()).error || msg; } catch (_) {}
        throw new Error(msg);
      }
      return raw ? res.blob() : res.json();
    } catch (e) {
      if (e.name === "AbortError") throw new Error("The scan took too long. Try again in a minute.");
      throw e;
    } finally { clearTimeout(timer); }
  }

  // ---------------------------------------------------------------- auth
  function showApp(signedIn) {
    $("#login").classList.toggle("hidden", signedIn);
    $("#app").classList.toggle("hidden", !signedIn);
    banner("");
    if (signedIn) { loadAuths(); loadHistory(); }
  }
  $("#loginBtn").addEventListener("click", async () => {
    $("#loginMsg").textContent = "";
    const { error } = await sb.auth.signInWithPassword({ email: $("#email").value.trim(), password: $("#password").value });
    if (error) $("#loginMsg").textContent = error.message;
  });
  $("#logoutBtn").addEventListener("click", () => sb.auth.signOut());
  sb.auth.onAuthStateChange((_evt, session) => showApp(!!session));
  sb.auth.getSession().then(({ data }) => showApp(!!data.session));

  document.querySelectorAll(".tab").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === b));
    ["scan", "history", "clients"].forEach((n) => $("#tab-" + n).classList.toggle("hidden", n !== b.dataset.tab));
  }));

  // ---------------------------------------------------------------- results
  async function downloadPdf(id, domain) {
    try {
      const blob = await api("/api/report?id=" + encodeURIComponent(id), { raw: true });
      const a = el("a", { href: URL.createObjectURL(blob), download: domain + "-security-report.pdf" });
      document.body.append(a); a.click(); a.remove();
    } catch (e) { alert(e.message); }
  }

  function renderResult(target, data) {
    const r = data.result, delta = data.delta;
    const real = r.findings.filter((f) => f.severity !== "Info");
    target.replaceChildren();
    target.append(el("div", { class: "card" },
      el("h2", {}, r.client ? r.client + " - " + r.domain : r.domain),
      el("div", { class: "stats" },
        el("div", { class: "stat" }, el("div", { class: "k" }, "Overall risk"), el("div", { class: "v" }, pill(r.rating))),
        el("div", { class: "stat" }, el("div", { class: "k" }, "Security score"), el("div", { class: "v" }, r.score + " / 100")),
        el("div", { class: "stat" }, el("div", { class: "k" }, "Issues found"), el("div", { class: "v" }, real.length))),
      data.active_checks === false ? el("div", { class: "banner warn" }, "Passive checks only. No valid written authorization is on file for this domain, so port and exposed-file checks were skipped.") : null,
      delta ? el("div", { class: "banner" }, "Since the last scan (score " + delta.previous_score + "): " + delta.resolved.length + " fixed, " + delta.new.length + " new, " + delta.persisting.length + " still open.") : null,
      r.checks.filter((c) => c.status === "error").map((c) => el("div", { class: "banner warn" }, c.name + ": could not complete. " + c.note)),
      el("div", { class: "actions" }, data.id ? el("button", { class: "primary", onclick: () => downloadPdf(data.id, r.domain) }, "Download PDF report") : null)));

    r.findings.forEach((f) => {
      target.append(el("details", {},
        el("summary", {}, pill(f.severity), el("strong", {}, f.title)),
        el("div", { class: "body" },
          el("h4", {}, "What this means"), el("div", {}, f.explanation),
          el("h4", {}, "Why it matters"), el("div", {}, f.impact),
          el("h4", {}, "How to fix it"), el("ol", {}, f.fix_steps.map((s) => el("li", {}, s))),
          el("div", { class: "muted small" }, "Effort: " + f.effort + "  |  Confidence: " + f.confidence),
          f.evidence ? el("code", {}, f.evidence) : null)));
    });
    if (r.passed.length) target.append(el("div", { class: "card" }, el("h3", {}, "What is already good"), el("ul", {}, r.passed.map((p) => el("li", {}, p)))));
    const tech = Object.entries(r.tech || {});
    if (tech.length) target.append(el("div", { class: "card" }, el("h3", {}, "Technology detected"),
      el("table", {}, tech.map(([k, v]) => el("tr", {}, el("th", {}, k), el("td", {}, v))))));
  }

  // ---------------------------------------------------------------- scan
  $("#scanBtn").addEventListener("click", async () => {
    const btn = $("#scanBtn"), msg = $("#scanMsg");
    msg.textContent = ""; msg.className = "muted";
    if (!$("#target").value.trim()) { msg.textContent = "Enter a domain."; return; }
    if (!$("#permission").checked) { msg.textContent = "Please confirm you have the owner's permission."; msg.className = "error"; return; }
    btn.disabled = true; msg.textContent = "Scanning... this usually takes 20-90 seconds.";
    try {
      const data = await api("/api/scan", { method: "POST", body: { target: $("#target").value, client: $("#client").value, permission_confirmed: true } });
      msg.textContent = ""; banner(""); renderResult($("#result"), data); loadHistory();
    } catch (e) { msg.textContent = e.message; msg.className = "error"; banner(e.message); }
    finally { btn.disabled = false; }
  });

  // ---------------------------------------------------------------- history
  function sparkline(rows) {
    const pts = rows.slice().reverse().map((r) => r.score);
    const box = $("#trend"); box.replaceChildren();
    if (pts.length < 2) return;
    const W = 300, H = 60, step = W / (pts.length - 1);
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("width", "100%"); svg.setAttribute("height", "60");
    const line = document.createElementNS(ns, "polyline");
    line.setAttribute("fill", "none"); line.setAttribute("stroke", "#12263f"); line.setAttribute("stroke-width", "2");
    line.setAttribute("points", pts.map((s, i) => `${(i * step).toFixed(1)},${(H - (s / 100) * (H - 6) - 3).toFixed(1)}`).join(" "));
    svg.append(line);
    box.append(el("p", { class: "muted small" }, "Score trend (oldest to newest)"), svg);
  }

  async function loadHistory() {
    const d = $("#histDomain").value.trim();
    const t = $("#histTable");
    try {
      const { scans } = await api("/api/scans" + (d ? "?domain=" + encodeURIComponent(d) : ""));
      t.replaceChildren(el("tr", {}, ["Date", "Domain", "Client", "Risk", "Score", ""].map((h) => el("th", {}, h))),
        scans.map((s) => el("tr", {},
          el("td", {}, s.scanned_at.slice(0, 16).replace("T", " ")), el("td", {}, s.domain), el("td", {}, s.client),
          el("td", {}, pill(s.rating)), el("td", {}, s.score),
          el("td", {}, el("button", { onclick: () => openScan(s.id) }, "Open"), " ",
            el("button", { onclick: () => downloadPdf(s.id, s.domain) }, "PDF")))));
      if (d) sparkline(scans); else $("#trend").replaceChildren();
    } catch (e) { banner(e.message); t.replaceChildren(el("tr", {}, el("td", { class: "error" }, e.message))); }
  }
  async function openScan(id) {
    try { renderResult($("#histResult"), await api("/api/scans?id=" + id)); $("#histResult").scrollIntoView(); }
    catch (e) { alert(e.message); }
  }
  $("#histBtn").addEventListener("click", loadHistory);

  // ---------------------------------------------------------------- clients / authorizations
  async function loadAuths() {
    const box = $("#authList");
    try {
      const { authorizations } = await api("/api/authorizations");
      box.replaceChildren(authorizations.length ? authorizations.map((a) => el("p", {},
        el("strong", {}, a.client_name), ": " + a.domains.join(", ") + " - signed by " + a.authorized_by + " on " + a.date + " (ref " + a.reference + ")"))
        : el("p", { class: "muted" }, "Nothing recorded yet."));
    } catch (e) { banner(e.message); box.replaceChildren(el("p", { class: "error" }, e.message)); }
  }
  $("#a_date").value = new Date().toISOString().slice(0, 10);
  $("#authBtn").addEventListener("click", async () => {
    const m = $("#authMsg"); m.textContent = ""; m.className = "muted";
    try {
      await api("/api/authorizations", { method: "POST", body: {
        client_name: $("#a_client").value, authorized_by: $("#a_by").value, role: $("#a_role").value,
        reference: $("#a_ref").value, date: $("#a_date").value, domains: $("#a_domains").value } });
      m.textContent = "Saved."; loadAuths();
    } catch (e) { m.textContent = e.message; m.className = "error"; }
  });
})();
