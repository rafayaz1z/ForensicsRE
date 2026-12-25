/* ForensicsRE workbench (GUI v2): our own script, no libraries, nothing loaded from another computer.
   It only makes the pages easier to use (shortcuts, steps, sorting, panes, polling). Every action is still a form
   or a request to the same local server, which checks the key, the session, the Origin and the CSRF token. */
"use strict";
(function () {
  const doc = document;
  const meta = (n) => { const m = doc.querySelector(`meta[name="${n}"]`); return m ? m.content : ""; };
  const BASE = meta("fre-base");
  const CSRF = meta("fre-csrf");
  doc.documentElement.classList.add("js");
  const $ = (s, el) => (el || doc).querySelector(s);
  const $$ = (s, el) => Array.from((el || doc).querySelectorAll(s));
  const typing = (el) => el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));

  /* text into the page: always textContent, never HTML from the server */
  function el(tag, attrs, ...kids) {
    const e = doc.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
    }
    for (const k of kids) e.append(k);
    return e;
  }

  async function getJSON(rest) {
    const r = await fetch(BASE + rest, { credentials: "same-origin", headers: { "Accept": "application/json" } });
    if (!r.ok) throw new Error(`${r.status}`);
    return r.json();
  }
  async function postJSON(rest, fields) {
    const body = new URLSearchParams(Object.assign({ csrf: CSRF }, fields || {}));
    const r = await fetch(BASE + rest, { method: "POST", credentials: "same-origin", body,
      headers: { "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json" } });
    let data = {};
    try { data = await r.json(); } catch (e) { data = { error: `answer ${r.status}` }; }
    data._status = r.status;
    return data;
  }
  window.FRE = { BASE, CSRF, getJSON, postJSON, el, $, $$ };

  /* ---------------------------------------------------------------- keyboard shortcuts */
  const dialog = $("#shortcuts");
  const openHelp = () => { if (dialog && !dialog.open) dialog.showModal(); };
  const sc = $("#sc-open"); if (sc) sc.addEventListener("click", openHelp);
  doc.addEventListener("keydown", (ev) => {
    if (ev.ctrlKey || ev.metaKey || ev.altKey) return;
    if (typing(ev.target)) { if (ev.key === "Escape") ev.target.blur(); return; }
    const k = ev.key;
    if (k === "?") { ev.preventDefault(); openHelp(); return; }
    if (k === "/") { const s = $("#gsearch") || $("#case-filter") || $("#table-filter"); if (s) { ev.preventDefault(); s.focus(); } return; }
    if (k === "n") { location.href = BASE + "new"; return; }
    if (k === "o") { const f = $("#case-filter"); if (f) { ev.preventDefault(); f.focus(); } else location.href = BASE + "#open"; return; }
    if (k === "j") { location.href = BASE + "jobs"; return; }
    const target = $(`[data-key="${CSS.escape(k)}"]`);
    if (target) { ev.preventDefault(); target.click(); }
  });

  /* ---------------------------------------------------------------- start screen */
  const all = $("#show-all");
  if (all) all.addEventListener("change", () => { location.href = BASE + (all.checked ? "?all=1" : ""); });
  const cf = $("#case-filter");
  if (cf) cf.addEventListener("input", () => {
    const q = cf.value.trim().toLowerCase();
    let shown = 0;
    for (const tr of $$("#case-table tbody tr")) { const hit = !q || tr.textContent.toLowerCase().includes(q); tr.hidden = !hit; if (hit) shown++; }
    const n = $("#case-count"); if (n) n.textContent = `${shown} shown`;
  });
  for (const tr of $$("tr[data-href]")) {
    tr.addEventListener("click", (ev) => { if (!ev.target.closest("a,button,input")) location.href = tr.dataset.href; });
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") location.href = tr.dataset.href; });
  }

  /* ---------------------------------------------------------------- sortable tables (rows already on the page) */
  for (const th of $$("table.grid.sortable th[data-sort]")) {
    th.tabIndex = 0;
    const sort = () => {
      const table = th.closest("table"), body = table.tBodies[0], idx = Array.from(th.parentNode.children).indexOf(th);
      const dir = th.getAttribute("aria-sort") === "ascending" ? -1 : 1;
      for (const o of $$("th", th.parentNode)) o.removeAttribute("aria-sort");
      th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
      const key = (tr) => { const c = tr.children[idx]; const v = c ? (c.dataset.v ?? c.textContent.trim()) : ""; return v; };
      const num = th.dataset.sort === "num";
      const rows = Array.from(body.rows).sort((a, b) => {
        const x = key(a), y = key(b);
        return dir * (num ? (parseFloat(x) || 0) - (parseFloat(y) || 0) : x.localeCompare(y));
      });
      body.append(...rows);
    };
    th.addEventListener("click", sort);
    th.addEventListener("keydown", (ev) => { if (ev.key === "Enter") sort(); });
  }

  /* ---------------------------------------------------------------- wizards (steps of one form) */
  for (const form of $$("form.wizard")) {
    const steps = $$("fieldset.step", form), marks = $$(".steps li", form.parentNode);
    let cur = 0;
    const show = (i) => {
      cur = Math.max(0, Math.min(i, steps.length - 1));
      steps.forEach((s, j) => { s.hidden = j !== cur; });
      marks.forEach((m, j) => { m.className = j < cur ? "done" : (j === cur ? "cur" : ""); });
      const first = $("input,select,textarea", steps[cur]); if (first) first.focus();
    };
    const valid = () => $$("input,select,textarea", steps[cur]).every((f) => f.reportValidity());
    form.addEventListener("click", (ev) => {
      const b = ev.target.closest("[data-step]"); if (!b) return;
      ev.preventDefault();
      if (b.dataset.step === "next") { if (valid()) show(cur + 1); } else show(cur - 1);
    });
    form.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter" && ev.target.tagName === "INPUT" && cur < steps.length - 1) { ev.preventDefault(); if (valid()) show(cur + 1); }
    });
    show(0);
  }
  const nameF = $("#nc-name"), numF = $("#nc-number");
  if (nameF && numF) {
    let touched = false;
    numF.addEventListener("input", () => { touched = true; });
    nameF.addEventListener("input", () => {
      if (touched) return;
      const slug = nameF.value.normalize("NFKD").replace(/[^A-Za-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40).toUpperCase();
      numF.value = slug.length >= 2 ? slug : "";
    });
  }
  for (const box of $$(".check input[type=checkbox]")) {
    const sync = () => box.closest(".check").classList.toggle("on", box.checked);
    box.addEventListener("change", sync); sync();
  }

  /* ---------------------------------------------------------------- jobs badge (top bar) */
  const badge = $("#jobs-badge");
  async function pollJobs() {
    try {
      const d = await getJSON("api/jobs");
      const running = d.jobs.filter((j) => !j.finished).length;
      if (badge) { badge.hidden = running === 0; badge.textContent = String(running); }
      doc.dispatchEvent(new CustomEvent("fre-jobs", { detail: d }));
      setTimeout(pollJobs, running || $("[data-live]") || $("#batch-card[data-finished=false]") ? 1000 : 4000);
    } catch (e) { setTimeout(pollJobs, 8000); }
  }
  if (badge) pollJobs();

  /* ---------------------------------------------------------------- Add Data Source: Check (type by content) */
  const probeBtn = $("#probe-btn"), addForm = $("#add-form");
  async function probe() {
    const out = $("#probe-out"), path = $("#src-path").value.trim();
    const kind = (addForm.querySelector("input[name=kind]:checked") || {}).value || "";
    if (!path) return;
    out.hidden = false; out.className = "notice"; out.textContent = "Checking ...";
    try {
      const r = await fetch(BASE + addForm.dataset.probe + "?" + new URLSearchParams({ kind, path }), { credentials: "same-origin" });
      const d = await r.json();
      out.replaceChildren();
      if (!d.ok) { out.className = "notice bad"; out.textContent = d.error; return; }
      out.className = d.warning ? "notice warn" : "notice ok";
      out.append(el("strong", { text: "Detected: " + d.label }), el("br"),
        `${d.files} file${d.files === 1 ? "" : "s"}, ${d.size.toLocaleString()} bytes`);
      if (d.warning) out.append(el("br"), d.warning);
    } catch (e) { out.className = "notice bad"; out.textContent = "The check did not answer."; }
  }
  if (probeBtn) { probeBtn.addEventListener("click", probe); $("#src-path").addEventListener("change", probe); }

  /* ---------------------------------------------------------------- jobs: live states, progress, Cancel */
  function progressNode(j) {
    const span = el("span");
    if (j.finished) return span;
    const p = j.progress;
    if (p && p.total && p.what === "recovering") {
      span.append(el("progress", { max: String(p.total), value: String(p.done), "aria-label": "recovering" }), ` recovering: ${p.done} of ${p.total} files done`);
    } else if (p && p.total) {
      const pct = Math.min(100, Math.floor(p.done * 100 / p.total));
      span.append(el("progress", { max: "100", value: String(pct), "aria-label": "hashing" }), ` hashing ${pct}%`);
    } else {
      span.append(el("progress", { "aria-label": "running" }), ` ${Math.round(j.seconds)} s`);
    }
    return span;
  }
  /* the jobs page and the batch card are drawn from api/jobs on every poll: new jobs appear, states, times and
     counters move, finished ones lose their Cancel button; nothing is reloaded */
  const fmtS = (s) => `${Math.round(s)} s`;
  function cancelBtn(kind, id, text) {
    const b = el("button", { class: `btn small danger js-cancel-${kind}`, type: "button", text });
    b.dataset[kind] = id; return b;
  }
  function drawJobs(d) {
    const live = $("#jobs-live[data-live]");
    if (live) {
      const out = [];
      if (d.batches.length) {
        const t = el("table", { class: "grid zebra" }), head = el("tr");
        for (const h of ["Batch", "What", "State", "Steps", "Time", ""]) head.append(el("th", { text: h }));
        t.append(el("thead", {}, head));
        const tb = el("tbody");
        for (const b of d.batches) {
          const tr = el("tr", { "data-batch": b.id });
          const steps = el("td"); steps.append(el("span", { class: "js-count", text: `${b.started} of ${b.total} started` }));
          if (b.note) steps.append(" \u00b7 " + b.note);
          const c = el("td"); if (!b.finished) c.append(cancelBtn("batch", b.id, "Cancel all"));
          tr.append(el("td", { class: "mono", text: b.id }), el("td", { text: b.label }), el("td", { class: "js-state", text: b.status }),
            steps, el("td", { class: "js-time", text: fmtS(b.seconds) }), c);
          tb.append(tr);
        }
        t.append(tb);
        out.push(el("h2", { text: "Batches" }), el("div", { class: "card" }, t));
      }
      if (d.jobs.length) {
        const t = el("table", { class: "grid zebra" }), head = el("tr");
        for (const h of ["Job", "What", "State", "Progress", "Time", ""]) head.append(el("th", { text: h }));
        t.append(el("thead", {}, head));
        const tb = el("tbody");
        for (const j of d.jobs) {
          const tr = el("tr", { "data-job": j.id });
          const what = el("td", { text: j.label }); what.append(el("br"), el("span", { class: "muted mono js-last", text: j.last }));
          const c = el("td"); if (!j.finished) c.append(cancelBtn("job", j.id, "Cancel"));
          const link = el("td"); link.append(el("a", { class: "mono", href: BASE + "jobs/" + j.id, text: j.id }));
          const pr = el("td", { class: "js-progress" }); pr.append(progressNode(j));
          tr.append(link, what, el("td", { class: "js-state", text: j.status }), pr, el("td", { class: "js-time", text: j.seconds.toFixed(1) + " s" }), c);
          tb.append(tr);
        }
        t.append(tb);
        out.push(el("h2", { text: "Jobs" }), el("div", { class: "card" }, t));
      }
      if (!out.length) out.push(el("div", { class: "card" }, el("p", { class: "muted", text: "No jobs yet: jobs appear here when you create a case, add a data source or start an analysis." })));
      live.replaceChildren(...out);
    }
    const card = $("#batch-card");
    if (card) {
      const b = d.batches.find((x) => x.id === card.dataset.batch);
      if (b) {
        $(".js-batch-state", card).textContent = b.status;
        $(".js-count", card).textContent = `${b.started} of ${b.total} started`;
        $(".js-time", card).textContent = fmtS(b.seconds);
        const rows = $$("tbody tr", card);
        b.steps.forEach((label, i) => {
          const tr = rows[i]; if (!tr) return;
          const jid = b.jobs[i];
          if (jid && tr.dataset.job !== jid) {
            tr.dataset.job = jid;
            const l = $(".js-link", tr); if (l) l.replaceChildren(el("a", { class: "mono", href: BASE + "jobs/" + jid, text: jid }));
          }
          const j = jid ? d.jobs.find((x) => x.id === jid) : null;
          $(".js-state", tr).textContent = j ? j.status : (b.finished ? "not started" : "waiting");
          $(".js-progress", tr).replaceChildren(j ? progressNode(j) : el("span"));
        });
        const note = $(".js-note", card); if (note) { note.hidden = !b.note; note.textContent = b.note; }
        if (b.finished) {
          for (const x of $$(".js-cancel-batch", card)) x.remove();
          if (card.dataset.finished === "false") {
            card.dataset.finished = "true";
            if (card.dataset.reload) {                 /* tool pages: a link to the finished result, nothing reloads by itself */
              const box = $(".js-offer", card);
              if (box) box.replaceChildren(el("a", { class: "btn small primary", href: location.href, text: "Show the result" }));
              return;
            }
            const offer = $(".js-offer", card);
            if (offer && !b.has_timeline && card.dataset.case) {
              getJSON("c/" + card.dataset.case + "/api/timeline").then((t) => {
                if (!t.due) return;
                const box = el("div", { class: "notice offer" });
                const go = el("button", { class: "btn small primary js-act", type: "button", text: "Make timeline now" });
                go.dataset.api = BASE + "c/" + card.dataset.case + "/"; go.dataset.action = "do/timeline";
                box.append(el("span", { text: "Timeline: " + t.reason + ". " }), go);
                offer.replaceChildren(box);
              }).catch(() => {});
            }
          }
        }
      }
    }
  }
  doc.addEventListener("fre-jobs", (ev) => drawJobs(ev.detail));
  doc.addEventListener("click", async (ev) => {
    const jb = ev.target.closest(".js-cancel-job"), bb = ev.target.closest(".js-cancel-batch");
    if (!jb && !bb) return;
    ev.preventDefault();
    const btn = jb || bb;
    btn.disabled = true; btn.textContent = "Cancelling ...";
    const d = jb ? await postJSON(`jobs/${jb.dataset.job}/cancel`) : await postJSON(`batches/${bb.dataset.batch}/cancel`);
    btn.textContent = d.cancelled ? "Cancel asked" : "Already finished";
  });

  /* ---------------------------------------------------------------- one job: its output while it runs */
  const jobCard = $("#job-card");
  if (jobCard && jobCard.dataset.finished === "false") {
    const tick = async () => {
      try {
        const j = await getJSON(`api/jobs/${jobCard.dataset.job}`);
        $("#job-output").textContent = j.output;
        $(".js-state", jobCard).textContent = j.status;
        $(".js-progress", jobCard).replaceChildren(progressNode(j));
        if (!j.finished) setTimeout(tick, 1000); else for (const b of $$(".js-cancel-job", jobCard)) b.remove();
      } catch (e) { setTimeout(tick, 4000); }
    };
    setTimeout(tick, 800);
  }

  /* ---------------------------------------------------------------- live output (Vulnerability workspace) */
  const live = $("#live-output");
  if (live) {
    const follow = async () => {
      let jid = live.dataset.job;
      if (!jid) { const card = $("#batch-card"); const r = card && $("tr[data-job]", card); jid = r ? r.dataset.job : ""; live.dataset.job = jid || ""; }
      if (!jid) { setTimeout(follow, 1000); return; }
      try {
        const j = await getJSON(`api/jobs/${jid}`);
        live.textContent = j.output.slice(-6000); live.scrollTop = live.scrollHeight;
        if (!j.finished) setTimeout(follow, 1000);
      } catch (e) { setTimeout(follow, 4000); }
    };
    follow();
  }

  /* ---------------------------------------------------------------- buttons that start a job (case overview) */
  for (const b of $$(".js-act")) b.addEventListener("click", async () => {
    b.disabled = true;
    const d = await postJSON(b.dataset.api.slice(BASE.length) + b.dataset.action, { fmt: "json" });
    if (d.batch) location.href = BASE + "jobs?batch=" + d.batch; else { b.disabled = false; alert(d.error || "Not started."); }
  });

  /* ================================================================ the assistant panel */
  const asst = $("#assist");
  if (asst) assistant(asst);

  function assistant(panel) {
    const API = panel.dataset.api, log = $("#assist-log"), btn = $("#assist-btn");
    const toggle = $("#ai-toggle"), warnP = $("#ai-warning"), stateP = $("#ai-state"), box = $("#assist-q");
    let sel = "";
    const show = (open, focus) => {
      panel.hidden = !open; btn.setAttribute("aria-expanded", String(open)); doc.body.classList.toggle("assist-open", open);
      sessionStorage.setItem("fre-assist", open ? "1" : ""); if (open && focus) box.focus();
    };
    btn.addEventListener("click", () => show(panel.hidden, true));
    $("#assist-close").addEventListener("click", () => show(false));
    const urlq = new URLSearchParams(location.search);
    if (sessionStorage.getItem("fre-assist") || urlq.get("assist") === "1") show(true, false);
    doc.addEventListener("fre-select", (ev) => { sel = ev.detail.row || ""; $("#assist-ctx").textContent = "Selection: " + (ev.detail.label || "none"); });
    toggle.checked = false;                     /* off by default, on every page */
    toggle.addEventListener("change", async () => {
      warnP.hidden = !toggle.checked; stateP.hidden = !toggle.checked;
      if (!toggle.checked) return;
      stateP.className = "muted"; stateP.textContent = "Checking the local AI ...";
      try {
        const d = await getJSON(API + "api/assist/ai");
        stateP.textContent = d.ready ? `Ready: model ${d.model}, timeout ${d.timeout} s.` + (d.warning ? " " + d.warning : "") : d.reason;
        stateP.className = d.ready ? (d.warning ? "notice warn" : "muted") : "notice bad";
      } catch (e) { stateP.className = "notice bad"; stateP.textContent = "Could not check the local AI (" + e.message + ")."; }
    });
    const scroll = () => { log.scrollTop = log.scrollHeight; };
    function chips(list, make) { const c = el("div", { class: "chips" }); for (const x of list) c.append(make(x)); return c; }
    function ruleBox(d) {
      const a = el("div", { class: "a" });
      a.append(el("div", { class: "muted", text: "Rule-made answer (no AI)" + (d.asked_with.length ? " \u00b7 with your selection: " + d.asked_with.join(", ") : "") }));
      a.append(el("pre", { class: "wrap", text: d.lines.join("\n") }));
      if (d.findings.length) {
        a.append(el("strong", { text: "Findings used" }));
        a.append(chips(d.findings, (f) => { const l = el("a", { class: "btn small", href: f.href, title: f.title }); l.append(el("span", { class: "sev " + f.severity, text: f.severity }), " " + f.id); return l; }));
      }
      if (d.guides.length) { a.append(el("strong", { text: "Guides" })); a.append(chips(d.guides, (g) => el("span", { class: "pill", text: `${g.id}: ${g.title}` }))); }
      if (d.actions.length) {
        a.append(el("strong", { text: "Suggestions (nothing runs until you press Start)" }));
        a.append(chips(d.actions, (x) => x.runnable ? el("a", { class: "btn small primary", href: x.href, text: x.label }) : el("span", { class: "pill", text: x.label })));
      }
      a.append(el("p", { class: "hint", text: (d.logged ? `Custody entry #${d.custody_seq} (ask_answered), answer SHA-256 ${d.answer_sha256.slice(0, 16)}\u2026` : "The custody entry could not be written.") + ` Same answer: py -3.14 ${d.command}` }));
      return a;
    }
    async function rule(fields) {
      const wait = el("div", { class: "a muted", text: "Looking it up ..." }); log.append(wait); scroll();
      log.setAttribute("aria-busy", "true");
      let d;
      try { d = await postJSON(API + "assist/ask", Object.assign({ fmt: "json", context: sel }, fields)); }
      finally { log.setAttribute("aria-busy", "false"); }
      wait.replaceWith(d._status !== 200 ? el("div", { class: "a notice bad", text: d.error || ("answer " + d._status) }) : ruleBox(d));
      scroll();
    }
    async function ai(fields) {
      const a = el("div", { class: "a ai" }); log.append(a); scroll();
      a.append(el("div", { class: "muted", text: "Local AI (EXPERIMENTAL): run.py ask --ai-chat" }));
      const d = await postJSON(API + "assist/ai", Object.assign({ fmt: "json", context: sel }, fields));
      if (d._status !== 200) { a.append(el("p", { class: "notice bad", text: d.error || ("answer " + d._status) })); scroll(); return; }
      const st = el("p", { text: "Asking the local model ..." }), bar = el("progress", { "aria-label": "waiting for the model" });
      const stop = el("button", { class: "btn small danger", type: "button", text: "Cancel" });
      stop.onclick = async () => { stop.disabled = true; await postJSON("batches/" + d.batch + "/cancel", { fmt: "json" }); };
      a.append(st, bar, stop);
      if (d.warning) a.append(el("p", { class: "notice warn", text: d.warning }));
      const poll = async () => {
        let r;
        try { r = await getJSON(API + "api/assist/ai/" + d.batch); } catch (e) { setTimeout(poll, 3000); return; }
        if (!r.finished) {
          st.textContent = `Waiting for the model ${d.model}: ${Math.round(r.seconds)} s (it usually needs 75 to 126 s; timeout ${d.timeout} s).`;
          setTimeout(poll, 1500); return;
        }
        bar.hidden = true; stop.hidden = true;
        st.textContent = `Finished (${r.status}) after ${Math.round(r.seconds)} s` + (r.result ? `; check of the AI answer: ${r.result}` : "") + ".";
        if (r.note) a.append(el("p", { class: "notice warn", text: r.note }));
        if (r.finding_ids.length) { a.append(el("strong", { text: "Finding ids the AI cited" })); a.append(chips(r.finding_ids, (i) => el("a", { class: "btn small", href: BASE + API + "?" + new URLSearchParams({ node: "findings", row: "f:" + i, tab: "finding" }), text: i }))); }
        if (r.status !== "cancelled") a.append(el("pre", { class: "wrap", text: r.output }));
        scroll();
      };
      poll();
    }
    function send(fields, text) {
      log.append(el("div", { class: "q", text: text + (sel ? "  [selection: " + sel + "]" : "") }));
      if (toggle.checked) ai(fields); else rule(fields);
    }
    for (const b of $$(".js-quick", panel)) b.addEventListener("click", () => send({ quick: b.dataset.quick }, b.textContent));
    $("#assist-form").addEventListener("submit", (ev) => { ev.preventDefault(); const q = box.value.trim(); if (!q) return; box.value = ""; send({ q }, q); });
    box.addEventListener("keydown", (ev) => { if (ev.key === "Enter" && !ev.shiftKey) { ev.preventDefault(); $("#assist-form").requestSubmit(); } });
    /* a link with ?assist=1&quick=next asks that listed question once the selection is known (like a click) */
    const qk = urlq.get("quick"), qb = qk && $(`.js-quick[data-quick="${CSS.escape(qk)}"]`, panel);
    if (qb && urlq.get("assist") === "1") setTimeout(() => qb.click(), 1200);
  }

  /* ================================================================ the workbench (three panes) */
  const wb = $("#wb-meta");
  if (wb) workbench(wb);

  function workbench(meta) {
    const API = meta.dataset.api;               /* "c/<case>/" */
    const state = { node: meta.dataset.startNode, q: meta.dataset.q, sort: "", dir: "asc", page: 1, filter: "", row: null,
                    tab: meta.dataset.startTab || "", group: "", rows: [], off: 0,
                    wantRow: meta.dataset.startRow || "" };
    const tbl = $("#main-table"), title = $("#table-title"), info = $("#pg-info"), body = $("#detail-body");
    const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== "" && v !== null && v !== undefined)).toString();

    /* --- splitters: drag or arrow keys; sizes kept in this browser (localStorage) */
    const root = doc.documentElement;
    const setVar = (k, px) => { root.style.setProperty(k, px + "px"); localStorage.setItem("fre" + k, String(px)); };
    for (const k of ["--tree-w", "--detail-h"]) { const v = localStorage.getItem("fre" + k); if (v) root.style.setProperty(k, v + "px"); }
    function splitter(elx, varName, axis, min, max) {
      const cur = () => parseInt(getComputedStyle(root).getPropertyValue(varName)) || (axis === "x" ? 290 : 300);
      elx.addEventListener("pointerdown", (ev) => {
        ev.preventDefault(); elx.setPointerCapture(ev.pointerId);
        const start = axis === "x" ? ev.clientX : ev.clientY, base = cur();
        const move = (e) => { const d = (axis === "x" ? e.clientX : e.clientY) - start;
          setVar(varName, Math.max(min, Math.min(max(), axis === "x" ? base + d : base - d))); };
        const up = () => { elx.removeEventListener("pointermove", move); elx.removeEventListener("pointerup", up); };
        elx.addEventListener("pointermove", move); elx.addEventListener("pointerup", up);
      });
      elx.addEventListener("keydown", (ev) => {
        const step = ev.shiftKey ? 60 : 20, grow = axis === "x" ? { ArrowRight: 1, ArrowLeft: -1 } : { ArrowUp: 1, ArrowDown: -1 };
        if (ev.key in grow) { ev.preventDefault(); setVar(varName, Math.max(min, Math.min(max(), cur() + grow[ev.key] * step))); }
      });
    }
    splitter($("#split-v"), "--tree-w", "x", 160, () => innerWidth - 360);
    splitter($("#split-h"), "--detail-h", "y", 90, () => innerHeight - 260);

    /* --- icons, Analyze this file, the right-click menu */
    function iconNode(name) {
      const src = $(`#icon-set [data-icon="${name}"] svg`);
      return src ? src.cloneNode(true) : null;
    }
    async function analyzeFile(row, btn) {
      if (btn) btn.disabled = true;
      const d = await postJSON(API + "files/analyze", { row, fmt: "json" });
      if (d.next) { location.href = d.next; return; }
      if (btn) btn.disabled = false;
      alert(d.error || "Not started.");
    }
    let menu = null;
    const closeMenu = () => { if (menu) { menu.remove(); menu = null; } };
    doc.addEventListener("click", closeMenu);
    doc.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeMenu(); });
    $("#main-table").addEventListener("contextmenu", (ev) => {
      const tr = ev.target.closest("tr[data-row]");
      if (!tr || !/^(file|carved):/.test(tr.dataset.row) || tr.dataset.node) return;
      ev.preventDefault(); closeMenu();
      menu = el("div", { class: "ctxmenu", role: "menu" });
      const a = el("button", { type: "button", role: "menuitem", text: "Analyze this file" });
      a.onclick = () => { closeMenu(); analyzeFile(tr.dataset.row, null); };
      const s = el("button", { type: "button", role: "menuitem", text: "Show its details" });
      s.onclick = () => { closeMenu(); tr.click(); };
      menu.append(a, s);
      menu.style.left = Math.min(ev.clientX, innerWidth - 220) + "px"; menu.style.top = Math.min(ev.clientY, innerHeight - 90) + "px";
      doc.body.append(menu); a.focus();
    });

    /* --- the tree */
    function nodeItem(n, level) {
      const li = el("li", { role: "treeitem", "aria-level": String(level), "data-node": n.id });
      if (n.children) li.setAttribute("aria-expanded", "false");
      const b = el("button", { class: "node", type: "button", "data-node": n.id, "aria-selected": "false" });
      const tw = el("span", { class: "tw", "aria-hidden": "true", text: n.children ? "\u203A" : "" });
      b.append(tw);
      const ic = iconNode(n.icon); if (ic) b.append(ic);
      b.append(el("span", { class: "lbl", text: n.label }));
      if (n.title) b.title = n.title;
      if (n.gone) b.classList.add("gone");
      if (n.count !== null && n.count !== undefined) b.append(el("span", { class: "cnt", text: String(n.count) }));
      if (n.deleted) b.append(el("span", { class: "del", text: `${n.deleted} deleted` }));
      li.append(b);
      return li;
    }
    async function expand(li) {
      if (li.getAttribute("aria-expanded") === "true") { li.setAttribute("aria-expanded", "false"); const g = $(":scope > ul", li); if (g) g.hidden = true; return; }
      li.setAttribute("aria-expanded", "true");
      let g = $(":scope > ul", li);
      if (g) { g.hidden = false; return; }
      g = el("ul", { role: "group" });
      li.append(g);
      try {
        const d = await getJSON(API + "api/tree?" + qs({ node: li.dataset.node }));
        const level = parseInt(li.getAttribute("aria-level") || "1") + 1;
        for (const n of d.nodes) g.append(nodeItem(n, level));
        if (!d.nodes.length) g.append(el("li", { class: "muted", text: "(nothing below)", style: "padding:2px 26px;font-size:12px" }));
      } catch (e) { g.append(el("li", { class: "muted", text: "could not load" })); }
    }
    /* a saved report: Open (a new tab) and Print / save as PDF (the browser's print dialog on a hidden frame) */
    function reportButtons(url) {
      const op = el("a", { class: "btn small", href: url, target: "_blank", rel: "noopener", text: "Open", "data-do": "open-report" });
      op.title = "Open the report in a new tab";
      const pr = el("button", { class: "btn small", type: "button", text: "Print / save as PDF", "data-do": "print-report" });
      pr.title = "Opens the print dialog; choose \"Save as PDF\" as the printer for a PDF file";
      pr.onclick = () => {
        const old = $("#print-frame"); if (old) old.remove();
        const f = el("iframe", { id: "print-frame", src: url, title: "Report to print", "aria-hidden": "true",
                                 style: "position:fixed;right:0;bottom:0;width:0;height:0;border:0" });
        f.addEventListener("load", () => { try { f.contentWindow.focus(); f.contentWindow.print(); } catch (e) { window.open(url, "_blank", "noopener"); } });
        doc.body.append(f);
      };
      return [op, " ", pr];
    }
    async function refreshCounts() {
      for (const node of ["", "findings", "sources"]) {
        if (node && !$(`#pane-tree li[data-node="${node}"] > ul`)) continue;
        let d;
        try { d = await getJSON(API + "api/tree?" + qs({ node })); } catch (e) { continue; }
        for (const n of d.nodes) {
          const b = $(`#pane-tree button.node[data-node="${CSS.escape(n.id)}"]`);
          if (!b || n.count === null || n.count === undefined) continue;
          let c = $(":scope > .cnt", b);
          if (!c) { c = el("span", { class: "cnt" }); b.append(c); }
          c.textContent = String(n.count);
        }
      }
    }
    state.refreshCounts = refreshCounts;
    let doneJobs = -1;
    doc.addEventListener("fre-jobs", (ev) => {
      const n = ev.detail.jobs.filter((j) => j.finished).length;
      if (doneJobs >= 0 && n !== doneJobs) { refreshCounts(); load(); }
      doneJobs = n;
    });
    function selectNode(id) {
      for (const b of $$("#pane-tree button.node")) b.setAttribute("aria-selected", b.dataset.node === id ? "true" : "false");
    }
    $("#pane-tree").addEventListener("click", (ev) => {
      const b = ev.target.closest("button.node"); if (!b) return;
      const li = b.parentNode;
      if (ev.target.closest(".tw") && li.hasAttribute("aria-expanded")) { expand(li); return; }
      if (li.hasAttribute("aria-expanded") && li.getAttribute("aria-expanded") === "false") expand(li);
      open(b.dataset.node);
    });

    /* --- the table */
    function open(node, keep) {
      state.node = node; state.page = 1; state.row = null;
      if (!keep) { state.sort = ""; state.filter = ""; $("#table-filter").value = ""; }
      selectNode(node);
      load();
    }
    async function load() {
      const pane = $("#table-wrap"), mine = state.loads = (state.loads || 0) + 1;   /* an older answer is dropped */
      title.replaceChildren(el("span", { class: "busy-dot", "aria-hidden": "true" }), "Loading ...");
      pane.setAttribute("aria-busy", "true");
      let d;
      try {
        d = await getJSON(API + "api/view?" + qs({ node: state.node, q: state.node === "search" ? state.q : "", sort: state.sort,
          dir: state.dir, page: state.page, filter: state.filter }));
      } catch (e) { if (mine === state.loads) title.textContent = "Could not load this view (" + e.message + ")"; return; }
      finally { if (mine === state.loads) pane.setAttribute("aria-busy", "false"); }
      if (mine !== state.loads) return;
      title.textContent = `${d.title} (${d.total})`;
      viewActions(d.actions || []);
      info.textContent = `page ${d.page} of ${d.pages}`;
      $("#pg-prev").disabled = d.page <= 1; $("#pg-next").disabled = d.page >= d.pages;
      const firstEmpty = $("#table-wrap > .empty"); if (firstEmpty) firstEmpty.remove();
      const head = el("tr");
      const ticks = d.rows.some((r) => r._export);
      state.sel = new Set();
      if (ticks) {
        const all = el("input", { type: "checkbox", "aria-label": "Tick every row with saved content on this page", class: "tick-all" });
        all.onchange = () => { for (const b of $$("#main-table tbody input.tick")) { b.checked = all.checked; b.onchange(); } };
        head.append(el("th", { class: "tick" }, all));
      }
      for (const c of d.columns) {
        const th = el("th", { "data-key": c.key, tabindex: "0", text: c.label, scope: "col" });
        if (state.sort === c.key) th.setAttribute("aria-sort", state.dir === "asc" ? "ascending" : "descending");
        head.append(th);
      }
      tbl.tHead.replaceChildren(head);
      const rows = [];
      for (const r of d.rows) {
        const tr = el("tr", { tabindex: "-1" });
        if (r._row) tr.dataset.row = r._row;
        if (r._node) tr.dataset.node = r._node;
        if (r._deleted) tr.classList.add("deleted");
        if (ticks) {
          const td = el("td", { class: "tick" });
          if (r._export) {
            const b = el("input", { type: "checkbox", class: "tick", "aria-label": "Tick for Export selected" });
            b.onchange = () => { if (b.checked) state.sel.add(r._row); else state.sel.delete(r._row); markSel(); };
            td.append(b);
          }
          tr.append(td);
        }
        for (const c of d.columns) {
          const v = r[c.key];
          const td = el("td");
          if (c.type === "sev" && v) td.append(el("span", { class: "sev " + v, text: v }));
          else if (c.type === "kind" && v) { const ic = iconNode(v); if (ic) td.append(ic); td.append(v); }
          else if (c.type === "name" && r.kind) { const ic = iconNode(r.kind); if (ic) td.append(ic); td.append(v === null || v === undefined ? "" : String(v)); }
          else if (c.type === "addon" && v) { td.className = "words"; String(v).split("_").forEach((p, i, all) => { td.append(i < all.length - 1 ? p + "_" : p); if (i < all.length - 1) td.append(el("wbr")); }); }
          else if (c.key === "sha256" && v) { td.className = "mono"; td.title = v; td.textContent = v.slice(0, 16) + "\u2026"; }
          else td.textContent = v === null || v === undefined ? "" : String(v);
          if (/^(created|modified|time|when|added)$/.test(c.key)) td.classList.add("when");
          tr.append(td);
        }
        if (r._report) { const td = tr.lastChild; td.append(" "); td.append(...reportButtons(r._report)); }
        if (r._links) { const td = tr.lastChild; for (const [n, href] of r._links) { td.append(" "); td.append(el("a", { href, text: n, target: "_blank", rel: "noopener" })); } }
        rows.push(tr);
      }
      tbl.tBodies[0].replaceChildren(...rows);
      state.rows = rows;
      if (!d.total) {
        const tr = el("tr"), td = el("td", { colspan: String(d.columns.length + (ticks ? 1 : 0)), class: "empty" });
        td.append(el("strong", { text: d.empty })); tr.append(td); tbl.tBodies[0].append(tr);
      }
      const want = state.wantRow ? rows.find((r) => r.dataset.row === state.wantRow) : null;
      const kept = !state.wantRow && state.row ? rows.find((r) => r.dataset.row === state.row) : null;   /* a job ended: same row */
      if (state.wantRow && !want) { state.row = state.wantRow; detail(); }
      else if (kept) { kept.classList.add("sel"); detail(); }
      else if (want || (rows.length && rows[0].dataset.row)) pick(want || rows[0], false);
      else { state.asked = (state.asked || 0) + 1; showTabs([]); state.group = ""; body.replaceChildren(el("p", { class: "muted choose-row", text: "Choose a row in the table to see its details." })); }
      state.wantRow = "";
    }
    function viewActions(list) {
      const box = $("#view-actions"); if (!box) return;
      box.replaceChildren();
      for (const a of list) {
        const b = el("button", { class: "btn small", type: "button", text: a.label, title: a.title, "data-do": a.do === "recover" ? "recover-all" : a.do });
        if (a.do === "recover") b.onclick = () => recover({ listing: a.listing, all: "1" }, b);
        else if (a.do === "export-all") b.onclick = () => exportRows({ all: "1", node: state.node, filter: state.filter, q: state.node === "search" ? state.q : "" }, b);
        else if (a.do === "export-selected") { b.disabled = true; b.onclick = () => exportRows({ rows: [...state.sel].join(",") }, b); }
        else continue;
        box.append(b);
      }
    }
    function markSel() {
      const b = $('#view-actions [data-do="export-selected"]');
      if (b) { b.disabled = !state.sel.size; b.textContent = state.sel.size ? `Export selected (${state.sel.size})` : "Export selected"; }
    }
    function resultNote(ok, text) {
      const note = $("#recover-result") || el("p", { id: "recover-result", class: "notice", role: "status" });
      note.className = "notice " + ok;
      note.textContent = text;
      $("#pane-table .toolbar").after(note);
    }
    async function exportRows(fields, btn) {
      if (btn) btn.disabled = true;
      const d = await postJSON(API + "do/export", Object.assign({ fmt: "json" }, fields));
      if (btn) btn.disabled = false;
      refreshCounts();
      if (d._status !== 200) { resultNote("bad", d.error || "Not exported."); return; }
      let text = d.message;
      for (const s of (d.left_out || []).slice(0, 5)) text += ` Left out: ${s.source_path}: ${s.why}.`;
      resultNote(d.left_out && d.left_out.length ? "warn" : "ok", text);
    }
    /* "Recover all" is a job: show its count, offer Stop (at the next file), then read what was done */
    async function followRecover(batch) {
      resultNote("warn", "Recovering ...");
      const note = $("#recover-result"), count = el("span", { text: "Recovering ... " }), bar = el("span");
      const stop = el("button", { class: "btn small danger", type: "button", text: "Stop" });
      stop.onclick = async () => { stop.disabled = true; stop.textContent = "Stopping at the next file ..."; await postJSON(`batches/${batch}/cancel`); };
      note.replaceChildren(count, bar, " ", stop);
      for (;;) {
        await new Promise((r) => setTimeout(r, 700));
        try {
          const d = await getJSON(API + `api/recover/${batch}`);
          if (d.finished) return Object.assign(d, { _status: 200 });
          bar.replaceChildren(d.total ? progressNode({ finished: false, progress: { what: "recovering", done: d.done, total: d.total } }) : "");
          count.textContent = d.total ? "" : "Checking the evidence and the listings ... ";
        } catch (e) { count.textContent = "No answer; still trying ... "; }
      }
    }
    async function recover(fields, btn) {
      if (btn) { btn.disabled = true; btn.dataset.text = btn.textContent; btn.textContent = "Recovering ..."; }
      let d = await postJSON(API + "do/recover", Object.assign({ fmt: "json" }, fields));
      if (d._status === 200 && d.batch) d = await followRecover(d.batch);
      if (btn) { btn.disabled = false; btn.textContent = btn.dataset.text; }
      resultNote(d._status === 200 ? (d.recovered && !d.stopped ? "ok" : "warn") : "bad", d._status === 200 ? d.message : (d.error || "Not recovered."));
      refreshCounts();
      const keep = state.row; state.tab = ""; await load();       /* load() keeps the chosen row when it is on this page */
      if (keep && !state.rows.some((r) => r.dataset.row === keep)) { state.row = keep; detail(); }
    }
    tbl.tHead.addEventListener("click", (ev) => { const th = ev.target.closest("th"); if (th) sortBy(th.dataset.key); });
    tbl.tHead.addEventListener("keydown", (ev) => { const th = ev.target.closest("th"); if (th && ev.key === "Enter") sortBy(th.dataset.key); });
    function sortBy(k) { state.dir = state.sort === k && state.dir === "asc" ? "desc" : "asc"; state.sort = k; state.page = 1; load(); }
    let ft;
    $("#table-filter").addEventListener("input", (ev) => { clearTimeout(ft); ft = setTimeout(() => { state.filter = ev.target.value; state.page = 1; load(); }, 250); });
    $("#pg-prev").addEventListener("click", () => { state.page--; load(); });
    $("#pg-next").addEventListener("click", () => { state.page++; load(); });
    tbl.tBodies[0].addEventListener("click", (ev) => { const tr = ev.target.closest("tr[data-row],tr[data-node]"); if (tr && !ev.target.closest("a,input")) pick(tr, true); });
    tbl.tBodies[0].addEventListener("dblclick", (ev) => { const tr = ev.target.closest("tr[data-node]"); if (tr) open(tr.dataset.node); });
    tbl.tBodies[0].addEventListener("keydown", (ev) => {
      const tr = ev.target.closest("tr"); if (!tr) return;
      const i = state.rows.indexOf(tr);
      if (ev.key === "ArrowDown" && state.rows[i + 1]) { ev.preventDefault(); pick(state.rows[i + 1], true); }
      if (ev.key === "ArrowUp" && state.rows[i - 1]) { ev.preventDefault(); pick(state.rows[i - 1], true); }
      if (ev.key === "Enter" && tr.dataset.node) open(tr.dataset.node);
    });
    function pick(tr, focus) {
      for (const r of state.rows) r.classList.remove("sel");
      tr.classList.add("sel"); if (focus) tr.focus();
      if (tr.dataset.row) {
        state.row = tr.dataset.row; state.off = 0; state.cFile = ""; state.cRight = ""; state.cStart = 1; state.cFind = "";
        const cells = [...tr.cells].filter((c) => !c.classList.contains("tick"));
        doc.dispatchEvent(new CustomEvent("fre-select", { detail: { row: state.row, label: (cells[0] ? cells[0].textContent : "") + (cells[2] ? " " + cells[2].textContent.slice(0, 60) : "") } }));
        if (state.lockTab) state.lockTab = false;
        else state.tab = "";                  /* chosen from the row's own tabs (its group's last tab) in detail() */
        detail();
      }
    }

    /* --- the detail tabs */
    for (const b of $$(".tabs button[data-tab]")) b.addEventListener("click", () => {
      if (b.hidden) return;
      state.tab = b.dataset.tab; if (state.group) localStorage.setItem("fre-tab:" + state.group, state.tab);
      state.off = 0; detail();
    });
    function markTab() { for (const b of $$(".tabs button[data-tab]")) b.setAttribute("aria-selected", b.dataset.tab === state.tab ? "true" : "false"); }
    function showTabs(list) { for (const b of $$(".tabs button[data-tab]")) b.hidden = !list.includes(b.dataset.tab); }
    function tabFor(group, list) {
      const last = localStorage.getItem("fre-tab:" + group);
      if (last && list.includes(last)) return last;
      return list[0];
    }
    markTab();
    function kv(pairs) { const dl = el("dl", { class: "kv" }); for (const [k, v] of pairs) dl.append(el("dt", { text: k }), el("dd", { text: v })); return dl; }
    function findingRows(list) {
      const t = el("table", { class: "grid" });
      for (const f of list) { const tr = el("tr"); tr.append(el("td", { class: "mono", text: f.id }), el("td")); tr.lastChild.append(el("span", { class: "sev " + f.severity, text: f.severity })); tr.append(el("td", { text: f.title })); t.append(tr); }
      return t;
    }
    async function detail() {
      const mine = state.asked = (state.asked || 0) + 1;    /* only the answer to the newest question is shown */
      markTab();
      if (!state.row) return;
      body.setAttribute("aria-busy", "true");
      body.replaceChildren(el("p", { class: "muted" }, el("span", { class: "busy-dot", "aria-hidden": "true" }), "Loading ..."));
      let d;
      const extra = state.tab === "code" ? { file: state.cFile, right: state.cRight, start: state.cStart, find: state.cFind } : {};
      try {
        d = await getJSON(API + "api/detail?" + qs(Object.assign({ row: state.row, tab: state.tab || "meta", off: state.off }, extra)));
        if (mine !== state.asked) return;
        state.group = d.group || ""; if (d.tabs) showTabs(d.tabs);
        if (d.not_here || !state.tab) {      /* this tab does not fit the row: its group's last tab, or its first */
          const want = tabFor(d.group, d.tabs);
          if (want !== (state.tab || "meta") || d.not_here) {
            state.tab = want; markTab();
            d = await getJSON(API + "api/detail?" + qs(Object.assign({ row: state.row, tab: state.tab, off: state.off }, state.tab === "code" ? extra : {})));
            if (mine !== state.asked) return;
          } else state.tab = want;
          markTab();
        }
      }
      catch (e) { if (mine !== state.asked) return; body.replaceChildren(el("p", { class: "notice bad", text: "Could not load (" + e.message + ")." })); return; }
      finally { if (mine === state.asked) body.setAttribute("aria-busy", "false"); }
      const out = [el("h3", { text: d.title, style: "margin-top:0" })];
      if (d.nocontent) out.push(el("p", { class: "notice warn nocontent", text: d.nocontent }));
      if (d.recover) {
        const go = el("button", { class: "btn small", type: "button", text: d.recover.tried ? "Recover again" : "Recover", "data-do": "recover" });
        go.title = "Copy the bytes now in this entry's last space into the case work folder, only if that space is free now";
        go.onclick = () => recover({ row: d.recover.row }, go);
        out.push(el("p", {}, go));
      }
      if (d.extract) {
        const go = el("button", { class: "btn small", type: "button", text: "Extract", "data-do": "extract" });
        go.title = "Read this live file from the evidence into the case work folder (SHA-256 and a custody entry)";
        go.onclick = async () => {
          go.disabled = true;
          const r = await postJSON(API + "do/extract", { row: d.extract.row, fmt: "json" });
          go.disabled = false;
          resultNote(r._status === 200 ? (r.extracted ? "ok" : "warn") : "bad", r._status === 200 ? r.message : (r.error || "Not extracted."));
          refreshCounts();
          state.tab = ""; detail();
        };
        out.push(el("p", {}, go));
      }
      if (d.recovery && d.recovery.stored_as) out.push(el("p", { class: "notice ok recovered", text:
        `${d.recovery.state} (confidence ${d.recovery.confidence}); SHA-256 ${d.recovery.sha256}; the tabs show the recovered copy (work/${d.recovery.stored_as}).` }));
      else if (d.recovery) out.push(el("p", { class: "notice warn", text: `${d.recovery.state}: ${d.recovery.why}` }));
      if (d.report_view) out.push(el("p", { class: "row" }, ...reportButtons(d.report_view)));
      if (d.export) {
        const ex = el("button", { class: "btn small", type: "button", text: "Export", "data-do": "export" });
        ex.title = "Copy this file into cases/<case>/exports/<time>/ with a manifest (SHA-256 checked)";
        ex.onclick = () => exportRows({ rows: d.row }, ex);
        const dl = el("a", { class: "btn small", href: d.download, download: "", text: "Download", "data-do": "download" });
        dl.title = "Download a copy of the saved file (logged in custody)";
        dl.addEventListener("click", () => setTimeout(refreshCounts, 1500));
        out.push(el("p", { class: "row" }, ex, dl));
      }
      if (d.analyze) {
        const go = el("button", { class: "btn small", type: "button", text: "Analyze this file" });
        go.title = "Add the saved copy as a new data source and choose analyses for it (nothing runs until you press Start)";
        go.onclick = () => analyzeFile(d.row, go);
        out.push(el("p", {}, go));
      }
      if (d.message) out.push(el("p", { class: "muted", text: d.message }));
      if (state.tab === "hex" && d.text !== undefined) {
        const nav = el("div", { class: "row" });
        const prev = el("button", { class: "btn small", type: "button", text: "\u2190 previous 4 KiB" }); prev.disabled = d.prev === null;
        const next = el("button", { class: "btn small", type: "button", text: "next 4 KiB \u2192" }); next.disabled = d.next === null;
        prev.onclick = () => { state.off = d.prev; detail(); }; next.onclick = () => { state.off = d.next; detail(); };
        nav.append(prev, next, el("span", { class: "muted", text: `offset ${d.off} of ${d.size} bytes` }));
        out.push(nav, el("pre", { text: d.text }));
      } else if (state.tab === "text" && d.text !== undefined) {
        if (d.cut) out.push(el("p", { class: "muted", text: "Only the first 256 KiB are shown." }));
        out.push(el("pre", { class: "wrap", text: d.text }));
      } else if (state.tab === "strings" && d.strings) {
        out.push(el("p", { class: "muted", text: `${d.strings.length} strings in the first ${d.scanned} bytes${d.cut ? " (cut)" : ""}` }));
        out.push(el("pre", { text: d.strings.map((s) => `${String(s.offset).padStart(10)}  ${s.encoding.padEnd(8)}  ${s.text}`).join("\n") }));
      } else if (state.tab === "meta" && d.fields) {
        out.push(kv(d.fields));
        if (d.pretty !== undefined) out.push(el("pre", { class: "wrap", text: d.pretty, style: "margin-top:10px" }));
        if (d.related && d.related.length) out.push(el("h4", { text: "Findings that name this row" }), findingRows(d.related));
      } else if (state.tab === "preview") {
        if (d.kind === "image") out.push(el("img", { src: d.src, alt: "preview of " + d.title }), el("p", { class: "muted", text: `picture (${d.picture}) by its first bytes` }));
        else if (d.kind === "text") out.push(el("pre", { class: "wrap", text: d.text }));
        else if (d.kind === "pdf") { out.push(kv(d.facts)); if (d.text) out.push(el("h4", { text: "Readable text" }), el("pre", { class: "wrap", text: d.text })); }
      } else if (state.tab === "finding") {
        if (d.finding) out.push(...findingView(d)); else if (d.related) {
          out.push(d.related.length ? findingRows(d.related) : el("p", { class: "muted", text: "No finding names this row." }));
        }
      } else if (state.tab === "custody" && d.entries) {
        if (!d.entries.length) out.push(el("p", { class: "muted", text: "No custody entry names this row." }));
        for (const e of d.entries) { out.push(el("p", { class: "mono", text: `#${e.seq} ${e.time} ${e.actor} ${e.action}` }), el("pre", { class: "wrap muted", text: e.detail })); }
      } else if (state.tab === "code" && d.left) {
        out.push(codeView(d));
      }
      body.replaceChildren(...out);
    }

    /* --- the Finding tab: everything about one finding, with links to the rows it names */
    function jump(x) {
      const a = el("a", { href: x.href, class: "btn small", text: x.label });
      a.addEventListener("click", (ev) => { ev.preventDefault(); state.wantRow = x.row; state.tab = x.tab || "meta"; state.lockTab = true; open(x.node); });
      return a;
    }
    function structureView(s) {
      const out = [];
      for (const p of s.intro) out.push(el("p", { text: p }));
      if (s.fields.length) out.push(kv(s.fields));
      if (s.items.length) {
        const has = (k) => s.items.some((r) => Array.isArray(r[k]) ? r[k].length : r[k]);
        const cols = [["when", "When"], ["where", "Where"], ["item", "Item"], ["values", "Values compared"], ["why", "Why it is listed"], ["detail", "Details"]].filter(([k]) => has(k));
        if (!cols.length) cols.push(["text", "Item"]);
        const t = el("table", { class: "grid zebra items" }), hr = el("tr");
        for (const [, label] of cols) hr.append(el("th", { text: label, scope: "col" }));
        t.append(el("thead", {}, hr));
        const tb = el("tbody");
        let group = null;
        for (const r of s.items) {
          if (r.group && r.group !== group) {      /* a line between items heads the items below it */
            group = r.group;
            tb.append(el("tr", { class: "group" }, el("th", { colspan: String(cols.length), scope: "rowgroup", text: r.group })));
          }
          const tr = el("tr");
          for (const [k] of cols) {
            const td = el("td");
            if (k === "values") { td.className = "vals"; for (const v of r.values) td.append(el("span", { text: v })); }
            else if (k === "item" && r.href) { td.append(jump({ label: (r.deleted ? "deleted: " : "") + (r.item || r.text), node: r.node, row: r.row, tab: r.tab, href: r.href })); }
            else { td.textContent = (k === "item" && r.deleted ? "deleted: " : "") + (r[k] || (k === "item" ? "" : "")); if (k === "item" && r.note) td.title = r.note; }
            tr.append(td);
          }
          tb.append(tr);
        }
        t.append(tb); out.push(t);
      }
      if (s.more) out.push(el("p", { class: "muted", text: s.more }));
      for (const p of s.outro) out.push(el("p", { text: p }));
      return out;
    }
    function findingView(d) {
      const f = d.finding, out = [];
      const head = el("p", { class: "fhead" });
      head.append(el("span", { class: "sev " + f.severity, text: f.severity }), ` confidence ${f.confidence || "not recorded"} \u00b7 add-on ${f.source || "-"}`);
      out.push(head);
      out.push(el("h4", { text: "How it was found" }));
      if (d.how) {
        const h = d.how;
        out.push(el("p", { text: `Made by ${h.addon || "-"}${h.version ? " " + h.version : ""} (${h.action}, custody entry #${h.custody_seq}, ${h.time || ""})` +
          (h.chosen_by ? `; add-on chosen by ${h.chosen_by}` : "") + (h.work_files.length ? `; work files: ${h.work_files.join(", ")}` : "") + "." }));
      } else out.push(el("p", { class: "muted", text: "No custody entry names this finding (older cases did not list them)." }));
      out.push(el("h4", { text: "Description and details" }));
      if (d.structure) {
        out.push(...structureView(d.structure));
        const plain = el("details", { class: "plain" }); plain.append(el("summary", { text: "The detail as stored (plain text)" }), el("pre", { class: "wrap", text: f.detail }));
        out.push(plain);
      } else out.push(el("pre", { class: "wrap", text: f.detail || "(no detail stored)" }));
      out.push(el("h4", { text: "Evidence" }));
      if (d.evidence) {
        const e = d.evidence;
        out.push(kv([["Evidence", `${e.id} ${e.name}`], ["SHA-256", e.sha256 || "-"], ["MD5", e.md5 || "-"], ["Size", e.size === null || e.size === undefined ? "-" : String(e.size)]]));
      } else out.push(el("p", { class: "muted", text: "This finding names no evidence item." }));
      out.push(el("h4", { text: "Not checked" }));
      const ul = el("ul"); for (const x of (f.not_checked || [])) ul.append(el("li", { text: x }));
      if (!(f.not_checked || []).length) ul.append(el("li", { text: "not recorded (the finding lists nothing; that does not mean everything was checked)" }));
      out.push(ul);
      out.push(el("h4", { text: "Guides that fit" }));
      if (d.guides.length) for (const g of d.guides) {
        const box = el("div", { class: "guide" });
        box.append(el("strong", { text: g.title }), el("span", { class: "muted", text: `  ${g.id}, pack ${g.pack}; why: ${g.why}` }), el("p", { text: g.meaning }));
        const ol = el("ol"); for (const s of g.next_steps) ol.append(el("li", { text: s })); box.append(ol);
        for (const l of g.limits) box.append(el("p", { class: "hint", text: "Limit: " + l }));
        out.push(box);
      } else out.push(el("p", { class: "muted", text: "No guide's trigger fits this finding." }));
      out.push(el("h4", { text: "Rows it refers to" }));
      if (d.links.length) { const c = el("div", { class: "chips" }); for (const x of d.links) c.append(jump(x)); out.push(c); }
      else out.push(el("p", { class: "muted", text: "It names no row of this case." }));
      if (d.corrected_by.length) out.push(el("p", { class: "notice warn", text: "Corrected by " + d.corrected_by.join(", ") + " (the old finding is never changed)." }));
      out.push(kv([["Location", f.location || "-"], ["Event time", f.event_time || "-"], ["Tags", (f.tags || []).join(", ") || "-"], ["Created", f.created || "-"]]));
      return out;
    }

    /* --- the Code tab: a text 400 lines at a time, search, a second text beside it */
    function codeView(d) {
      const wrap = el("div");
      const bar = el("div", { class: "row", style: "margin-bottom:8px" });
      const pickL = el("select", { "aria-label": "Text" }), pickR = el("select", { "aria-label": "Side by side with" });
      pickR.append(el("option", { value: "", text: "(nothing beside it)" }));
      for (const f of d.files) {
        const o = el("option", { value: f.name, text: `${f.kind}: ${f.name}` }); if (f.name === d.left.name) o.selected = true; pickL.append(o);
        const o2 = el("option", { value: f.name, text: `${f.kind}: ${f.name}` }); if (d.right && f.name === d.right.name) o2.selected = true; pickR.append(o2);
      }
      pickL.onchange = () => { state.cFile = pickL.value; state.cStart = 1; detail(); };
      pickR.onchange = () => { state.cRight = pickR.value; detail(); };
      const find = el("input", { type: "search", placeholder: "Search this text", "aria-label": "Search this text", value: state.cFind || "", style: "width:14em" });
      find.onkeydown = (e) => { if (e.key === "Enter") { state.cFind = find.value; detail(); } };
      const prev = el("button", { class: "btn small", type: "button", text: "\u2190 earlier lines" }); prev.disabled = d.left.start <= 1;
      const next = el("button", { class: "btn small", type: "button", text: "later lines \u2192" }); next.disabled = d.left.start + d.page > d.left.total;
      prev.onclick = () => { state.cStart = Math.max(1, d.left.start - d.page); detail(); };
      next.onclick = () => { state.cStart = d.left.start + d.page; detail(); };
      bar.append(pickL, el("span", { class: "muted", text: "beside:" }), pickR, find, prev, next,
        el("span", { class: "muted", text: `lines ${d.left.start} to ${Math.min(d.left.total, d.left.start + d.page - 1)} of ${d.left.total}` }));
      wrap.append(bar);
      if (d.matches) {
        const m = el("p", { class: "muted" });
        m.append(`${d.matches.length} line${d.matches.length === 1 ? "" : "s"} with "${d.find}": `);
        for (const n of d.matches.slice(0, 40)) { const a = el("button", { class: "btn small", type: "button", text: String(n) }); a.onclick = () => { state.cStart = Math.max(1, n - 5); detail(); }; m.append(a, " "); }
        wrap.append(m);
      }
      const block = (part) => {
        const pre = el("pre", { class: "mono" });
        pre.textContent = part.lines.map((x, i) => `${String(part.start + i).padStart(6)}  ${x}`).join("\n");
        const box = el("div", { style: "flex:1;min-width:0;overflow:auto" }); box.append(el("div", { class: "muted", text: `${part.kind}: ${part.name}` }), pre);
        return box;
      };
      const cols = el("div", { style: "display:flex;gap:14px" });
      cols.append(block(d.left)); if (d.right) cols.append(block(d.right));
      wrap.append(cols, el("p", { class: "limits", text: d.limits }));
      return wrap;
    }

    /* --- actions: Make timeline, Make report (jobs) */
    for (const b of $$(".js-action")) b.addEventListener("click", async () => {
      b.disabled = true;
      const d = await postJSON(API + b.dataset.action, { fmt: "json" });
      if (d.batch) location.href = BASE + "jobs?batch=" + d.batch; else { b.disabled = false; alert(d.error || "Not started."); }
    });

    state.lockTab = Boolean(meta.dataset.startTab);
    open(state.node, true);
  }
})();
