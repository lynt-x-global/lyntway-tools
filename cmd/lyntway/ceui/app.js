// The Community Edition's receipts UI. No framework and no build step.
// Every value from a receipt is placed with textContent, never as markup,
// and nothing sets a style attribute: the CSP drops both.
"use strict";

(function () {
  const $ = (id) => document.getElementById(id);
  const tokenKey = "lyntway.ce.token";
  let status = null;
  let oldest = "";
  let newestSeen = "";

  function headers() {
    const t = sessionStorage.getItem(tokenKey);
    return t ? { Authorization: "Bearer " + t } : {};
  }

  async function api(path) {
    const res = await fetch(path, { headers: headers(), cache: "no-store" });
    if (res.status === 401) {
      $("tokenform").hidden = false;
      throw new Error("token");
    }
    if (!res.ok) throw new Error(path + " answered " + res.status);
    return res.json();
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function chip(kind, value) {
    return el("span", "chip " + kind + "-" + String(value).replace(/[^a-z_]/g, ""), value || "unknown");
  }

  function when(iso) {
    const d = new Date(iso);
    if (isNaN(d)) return iso;
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
  }

  function copyable(pre, text) {
    pre.textContent = text;
    pre.title = "Click to copy";
    pre.addEventListener("click", () => {
      navigator.clipboard && navigator.clipboard.writeText(text);
      pre.classList.add("copied");
      setTimeout(() => pre.classList.remove("copied"), 900);
    });
  }

  function renderStatus() {
    const meta = $("meta");
    meta.replaceChildren();
    const key = el("span", null, "signed by ");
    key.append(el("span", "mono", status.key.id));
    const pol = el("span", null, "policy ");
    pol.append(el("span", "mono", status.policy.id + " " + status.policy.version));
    meta.append(key, pol, el("span", null, status.version));

    const note = $("keynote");
    note.replaceChildren(el("strong", null, "Self-signed. "), document.createTextNode(status.key.note));
    note.hidden = false;

    const perr = $("policyerror");
    const warns = status.policy.warnings || [];
    perr.hidden = !status.policy.error && warns.length === 0;
    perr.replaceChildren();
    if (status.policy.error) {
      perr.append(el("div", null, "The policy file was refused and the last good policy is still deciding: " + status.policy.error));
    }
    for (const w of warns) perr.append(el("div", null, "Policy: " + w));

    const origin = location.origin;
    const tokenLine = status.token_required ? ' -H "X-Lyntway-Token: $LYNTWAY_TOKEN"' : "";
    copyable($("hint-openai"), "export OPENAI_BASE_URL=" + origin + "/v1");
    copyable($("hint-anthropic"), "export ANTHROPIC_BASE_URL=" + origin + "/anthropic");
    copyable($("hint-curl"),
      "curl " + origin + "/v1/chat/completions" + tokenLine + " \\\n" +
      '  -H "Authorization: Bearer $OPENAI_API_KEY" -H "Content-Type: application/json" \\\n' +
      "  -d '{\"model\":\"gpt-4o-mini\",\"messages\":[{\"role\":\"user\",\"content\":\"Reply to jordan.sample@example.com\"}]}'");
    const rows = $("routes");
    rows.replaceChildren();
    for (const r of status.routes) {
      const tr = el("tr");
      tr.append(el("td", null, r.name), el("td", "mono", r.name === "openai" ? "/v1/…  or  /openai/…" : r.prefix + "/…"), el("td", "mono", r.upstream));
      rows.append(tr);
    }
  }

  function findingCell(findings, mode) {
    const td = el("td");
    if (!findings || findings.length === 0) {
      // "Nothing found" only when everything was read. A degraded or
      // bypassed receipt found nothing in what it read, which is not the
      // same thing, and the list must not say it is.
      td.append(el("span", "none", mode && mode !== "full" ? "not fully checked; nothing found in what was read" : "nothing found"));
      return td;
    }
    for (const f of findings) {
      const line = el("span", "finding");
      line.append(document.createTextNode(f.label + " ×" + f.count + " "));
      line.append(el("span", "mono", f.class));
      line.append(document.createTextNode(" · " + f.decision));
      if (f.model) line.append(el("span", "model", " (a model's finding: " + f.model + ")"));
      td.append(line);
    }
    return td;
  }

  function row(r) {
    const tr = el("tr");
    tr.dataset.id = r.id;
    tr.append(
      el("td", null, when(r.issued_at)),
      el("td", "mono", r.chain),
      el("td", null, r.direction),
    );
    const dec = el("td");
    dec.append(chip("decision", r.decision));
    tr.append(dec, findingCell(r.findings, r.mode));
    const prov = el("td");
    prov.append(chip("prov", r.provenance));
    const mode = el("td");
    mode.append(chip("mode", r.mode));
    tr.append(prov, mode);
    tr.addEventListener("click", () => openReceipt(r));
    return tr;
  }

  async function loadPage(append) {
    const q = append && oldest ? "?limit=50&before=" + encodeURIComponent(oldest) : "?limit=50";
    const data = await api("/api/receipts" + q);
    const rows = $("rows");
    if (!append) rows.replaceChildren();
    for (const r of data.receipts) rows.append(row(r));
    if (data.receipts.length) oldest = data.receipts[data.receipts.length - 1].id;
    if (!append && data.receipts.length) newestSeen = data.receipts[0].id;
    $("count").textContent = data.total + (data.total === 1 ? " receipt" : " receipts");
    $("more").hidden = rows.children.length >= data.total;
    $("empty").hidden = data.total !== 0;
    $("list").hidden = data.total === 0;
  }

  async function poll() {
    if (document.hidden || !status) return;
    try {
      const data = await api("/api/receipts?limit=50");
      if (!data.receipts.length || data.receipts[0].id === newestSeen) return;
      await loadPage(false);
      const first = $("rows").firstElementChild;
      if (first) {
        first.classList.add("fresh");
        setTimeout(() => first.classList.remove("fresh"), 1500);
      }
    } catch (e) { /* the next tick tries again */ }
  }

  function fact(dl, label, value, mono) {
    dl.append(el("dt", null, label));
    const dd = el("dd", mono ? "mono" : null);
    if (value instanceof Node) dd.append(value); else dd.textContent = value || "—";
    dl.append(dd);
  }

  async function openReceipt(entry) {
    const drawer = $("drawer");
    $("d-title").textContent = entry.direction + " · " + entry.chain;
    $("d-verified").hidden = true;
    const raw = await api("/api/receipts/" + encodeURIComponent(entry.id));
    $("d-raw").textContent = JSON.stringify(raw, null, 2);
    const dl = $("d-facts");
    dl.replaceChildren();
    fact(dl, "Receipt", raw.id, true);
    fact(dl, "Issued", when(raw.issued_at));
    fact(dl, "Action", raw.action.method + " → " + (raw.action.destination || raw.action.target || ""));
    fact(dl, "Actor", raw.actor.id + " (" + (raw.actor.source || "none") + ", not verified)");
    const prov = el("span");
    prov.append(chip("prov", entry.provenance));
    if (raw.evidence && raw.evidence.vantage) prov.append(document.createTextNode(" at " + raw.evidence.vantage));
    fact(dl, "Evidence", prov);
    const gov = el("span");
    gov.append(chip("decision", raw.governance.decision), document.createTextNode(" "), chip("mode", raw.governance.mode));
    fact(dl, "Governance", gov);
    if (raw.governance.components) {
      const notes = raw.governance.components.filter((c) => c.health && c.health !== "healthy");
      if (notes.length) {
        const ul = el("span");
        for (const c of notes) ul.append(el("span", "finding", c.name + ": " + (c.detail || c.health)));
        fact(dl, "Not fully read", ul);
      }
    }
    const found = findingCell(entry.findings, entry.mode);
    fact(dl, "Found", found.firstChild ? found : "nothing");
    fact(dl, "Policy", raw.governance.policy.id + " " + raw.governance.policy.version, true);
    fact(dl, "Chain", raw.chain.id + " · position " + raw.chain.seq, true);
    fact(dl, "Signed by", raw.issuer.key_id + " — this deployment's own key", true);
    fact(dl, "Input digest", raw.content.input_digest, true);

    const blob = new Blob([JSON.stringify(raw)], { type: "application/json" });
    const dl1 = $("d-download");
    dl1.href = URL.createObjectURL(blob);
    dl1.download = raw.id + ".json";
    // Fetched with the token and saved from a blob. A plain download link
    // sent no token, got a 401, and saved its JSON error under the
    // receipt file's name, which then failed to verify for a reason that
    // had nothing to do with the receipts.
    $("d-export").onclick = (ev) => { ev.preventDefault(); exportFile(entry.file); };
    $("d-verify").onclick = () => verify(entry.id);
    drawer.hidden = false;
  }

  async function exportFile(file) {
    const res = await fetch("/export/" + encodeURIComponent(file), { headers: headers(), cache: "no-store" });
    if (!res.ok) {
      alertBox("The export was refused (" + res.status + "); nothing was saved.");
      return;
    }
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = file;
    document.body.append(a);
    a.click();
    a.remove();
  }

  function alertBox(text) {
    const box = $("d-verified");
    box.replaceChildren(el("div", "verdict", text));
    box.hidden = false;
  }

  async function verify(id) {
    const box = $("d-verified");
    box.replaceChildren(el("div", null, "Checking…"));
    box.hidden = false;
    const v = await api("/api/receipts/" + encodeURIComponent(id) + "/verify");
    box.replaceChildren();
    box.append(el("div", "verdict", v.signature === "valid" ? "Signature valid" : "Signature NOT valid"));
    if (v.error) box.append(el("div", null, v.error));
    box.append(el("div", null, v.chain.intact
      ? "Chain " + v.chain.id + ": no receipt is missing between positions " + v.chain.first + " and " + v.chain.position +
        " (" + v.chain.checked + " checked). This cannot show that none was removed before position " + v.chain.first +
        " or after the last one written."
      : "Chain " + v.chain.id + " did not verify: " + (v.chain.error || "unknown")));
    for (const w of v.warnings || []) box.append(el("div", null, "Note: " + w));
    box.append(el("h3", null, "Check it yourself, offline"));
    const pre = el("pre", "copy");
    copyable(pre, v.command);
    box.append(pre, el("p", "caveat", v.caveat));
  }

  async function start() {
    try {
      status = await api("/api/status");
    } catch (e) {
      return;
    }
    $("tokenform").hidden = true;
    renderStatus();
    await loadPage(false);
    setInterval(poll, 2500);
  }

  $("tokenentry").addEventListener("submit", (ev) => {
    ev.preventDefault();
    sessionStorage.setItem(tokenKey, $("tokeninput").value);
    start();
  });
  $("d-close").addEventListener("click", () => { $("drawer").hidden = true; });
  document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") $("drawer").hidden = true; });
  $("more").addEventListener("click", () => loadPage(true));
  start();
})();
