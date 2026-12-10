"use strict";

const state = { maxTargets: 300, polling: null, shareTtl: 86400, shareUrl: null };

const el = (id) => document.getElementById(id);

function formatDuration(seconds) {
  if (!seconds || seconds <= 0) return "";
  const hours = Math.round(seconds / 3600);
  if (hours >= 48) return `${Math.round(hours / 24)} days`;
  if (hours >= 1) return `${hours} hour${hours === 1 ? "" : "s"}`;
  const mins = Math.round(seconds / 60);
  return `${mins} minute${mins === 1 ? "" : "s"}`;
}

async function loadConfig() {
  try {
    const res = await fetch("/api/config");
    const cfg = await res.json();
    state.maxTargets = cfg.max_targets_per_request;
    el("limit-hint").textContent = `(one per line, up to ${state.maxTargets})`;
    if (cfg.enable_sharing) {
      state.shareTtl = cfg.share_ttl_seconds || state.shareTtl;
      el("share-label").textContent =
        `Save & share results publicly via a link (expires in ${formatDuration(state.shareTtl)})`;
      el("share-option").hidden = false;
    }
  } catch (_e) {
    el("limit-hint").textContent = "(one per line)";
  }
}

function parseTargets() {
  return el("targets").value
    .split(/[\n,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
}

function showError(msg) {
  const box = el("form-error");
  box.textContent = msg;
  box.hidden = !msg;
}

function setBusy(busy) {
  el("scan-btn").disabled = busy;
  el("scan-btn").textContent = busy ? "Analyzing…" : "Analyze";
  el("status-panel").hidden = !busy;
}

async function startScan() {
  showError("");
  const targets = parseTargets();
  if (targets.length === 0) {
    showError("Enter at least one hostname or URL.");
    return;
  }
  if (targets.length > state.maxTargets) {
    showError(`Too many targets: ${targets.length}. Maximum is ${state.maxTargets}.`);
    return;
  }

  el("results").innerHTML = "";
  el("share-banner").hidden = true;
  state.shareUrl = null;
  setBusy(true);
  el("status-text").textContent = "Submitting…";

  const share = el("share-results").checked;
  let submit;
  try {
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        targets,
        bypass_cache: el("bypass-cache").checked,
        share,
        simulate_clients: el("simulate-clients").checked,
      }),
    });
    submit = await res.json();
    if (!res.ok) {
      throw new Error(submit.detail || "Scan request failed.");
    }
  } catch (e) {
    setBusy(false);
    showError(e.message || "Could not submit scan.");
    return;
  }

  // Remember the share link so it can be revealed once results are ready.
  state.shareUrl = submit.share_url || null;
  pollJob(submit.job_id);
}

function showShareBanner(url) {
  if (!url) return;
  el("share-url").value = url;
  el("share-expiry").textContent =
    `Anyone with this link can view these results for the next ${formatDuration(state.shareTtl)}.`;
  el("share-banner").hidden = false;
}

function pollJob(jobId) {
  const statusUrl = `/api/jobs/${jobId}/status`;
  const resultUrl = `/api/jobs/${jobId}`;
  let attempts = 0;

  const tick = async () => {
    attempts += 1;
    try {
      const res = await fetch(statusUrl);
      const status = await res.json();
      el("status-text").textContent =
        `Status: ${status.status}` +
        (status.total ? ` (${status.completed}/${status.total} hosts)` : "");

      if (status.status === "finished" || status.status === "failed") {
        clearInterval(state.polling);
        const jobRes = await fetch(resultUrl);
        const job = await jobRes.json();
        setBusy(false);
        renderResults(job);
        if (status.status === "finished" && state.shareUrl) {
          showShareBanner(state.shareUrl);
        }
        return;
      }
    } catch (_e) {
      // transient error; keep polling
    }
    if (attempts > 300) {
      clearInterval(state.polling);
      setBusy(false);
      showError("Timed out waiting for results.");
    }
  };

  clearInterval(state.polling);
  state.polling = setInterval(tick, 1000);
  tick();
}

function renderResults(job) {
  const container = el("results");
  container.innerHTML = "";

  if (job.status === "failed") {
    showError(job.error || "The scan job failed.");
    return;
  }
  (job.results || []).forEach((host) => container.appendChild(renderHost(host)));
}

function gradeClass(grade) {
  return "grade-" + grade;
}

function pill(ok, textOk, textBad, warn) {
  const cls = warn ? "warn" : ok ? "ok" : "bad";
  const span = document.createElement("span");
  span.className = "pill " + cls;
  span.textContent = ok ? textOk : textBad;
  return span;
}

const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4, good: 5 };

function statusWord(grade) {
  return {
    "A+": "Excellent", "A": "Strong", "B": "Good", "C": "Fair",
    "D": "Weak", "E": "Poor", "F": "Failing",
  }[grade] || "Graded";
}

function findingsNote(findings) {
  const actionable = (findings || []).filter(
    (f) => f.severity !== "good" && f.severity !== "info");
  if (!actionable.length) return "No issues found";
  const counts = {};
  actionable.forEach((f) => { counts[f.severity] = (counts[f.severity] || 0) + 1; });
  const parts = ["critical", "high", "medium", "low"]
    .filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
  const n = actionable.length;
  return `${n} finding${n === 1 ? "" : "s"} to review (${parts.join(", ")})`;
}

function renderHost(host) {
  const card = document.createElement("div");
  card.className = "result-card";
  card.dataset.grade = host.grade;
  const reachable = host.reachable;

  // ---- Verdict band (always visible: grade, identity, score, meters) ----
  const band = document.createElement("div");
  band.className = "verdict";
  if (reachable) {
    band.setAttribute("role", "button");
    band.setAttribute("tabindex", "0");
    band.setAttribute("aria-expanded", "false");
    const toggle = () => {
      const open = card.classList.toggle("open");
      band.setAttribute("aria-expanded", open ? "true" : "false");
    };
    band.addEventListener("click", toggle);
    band.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggle();
      }
    });
  }

  const top = document.createElement("div");
  top.className = "verdict-top";

  const badge = document.createElement("div");
  badge.className = "grade-badge " + gradeClass(host.grade);
  badge.textContent = host.grade;

  const idWrap = document.createElement("div");
  idWrap.className = "verdict-id";
  const h3 = document.createElement("h3");
  h3.textContent = host.hostname + (host.port !== 443 ? ":" + host.port : "");
  const meta = document.createElement("div");
  meta.className = "result-meta";
  let metaText = host.ip_address ? host.ip_address : "";
  if (reachable) {
    metaText += metaText ? " · " : "";
    metaText += `scanned in ${host.duration_seconds}s`;
  }
  meta.textContent = metaText;
  if (host.from_cache) {
    const tag = document.createElement("span");
    tag.className = "cache-tag";
    tag.textContent = "cached";
    meta.appendChild(tag);
  }
  idWrap.append(h3, meta);

  const verdict = document.createElement("div");
  verdict.className = "verdict-line";
  const word = document.createElement("span");
  word.className = "verdict-word";
  word.textContent = reachable ? statusWord(host.grade) : "Unreachable";
  verdict.appendChild(word);
  if (reachable) {
    const note = document.createElement("span");
    note.className = "verdict-note";
    note.textContent = findingsNote(host.findings);
    verdict.appendChild(note);
  }
  idWrap.appendChild(verdict);

  top.append(badge, idWrap);

  if (reachable) {
    const score = document.createElement("div");
    score.className = "verdict-score";
    score.innerHTML = `<span class="num">${host.score}</span><span class="den">/100</span>`;
    const caret = document.createElement("span");
    caret.className = "caret";
    caret.textContent = "▾";
    top.append(score, caret);
  }
  band.appendChild(top);
  if (reachable) band.appendChild(renderMeters(host.breakdown));
  card.appendChild(band);

  if (!reachable) {
    const err = document.createElement("div");
    err.className = "error-banner";
    err.textContent = "⚠ " + (host.error || "Host unreachable.");
    card.appendChild(err);
    return card;
  }

  // ---- Body (evidence, collapsible) ----
  const body = document.createElement("div");
  body.className = "result-body";

  body.appendChild(sectionTitle("At a glance"));
  body.appendChild(renderSummary(host));

  if (host.findings && host.findings.length) {
    const sorted = host.findings.slice().sort(
      (a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
    body.appendChild(sectionTitle("Findings"));
    body.appendChild(renderFindings(sorted));
  }

  if (host.certificate) {
    body.appendChild(sectionTitle("Certificate"));
    body.appendChild(renderCertificate(host.certificate, host));
  }

  // The full presented chain, with each certificate individually inspectable.
  if (host.certificate_chain && host.certificate_chain.length) {
    body.appendChild(sectionTitle(`Certificate chain (${host.certificate_chain.length})`));
    body.appendChild(renderChain(host.certificate_chain));
  }

  body.appendChild(sectionTitle("Protocols"));
  body.appendChild(renderProtocols(host.protocols));

  if (host.key_exchange_groups && host.key_exchange_groups.length) {
    body.appendChild(sectionTitle(`Key exchange (${host.key_exchange_groups.length})`));
    body.appendChild(renderKexGroups(host));
  }

  if (host.ciphers && host.ciphers.length) {
    body.appendChild(sectionTitle(`Cipher suites (${host.ciphers.length})`));
    body.appendChild(renderCiphers(host.ciphers));
  }

  if (host.client_sim_checked && host.client_simulations && host.client_simulations.length) {
    const sims = host.client_simulations;
    const ok = sims.filter((s) => s.connects).length;
    body.appendChild(sectionTitle(
      `Client handshake simulation (${ok}/${sims.length} connect)`));
    body.appendChild(renderClientSims(sims));
  }

  card.appendChild(body);
  return card;
}

// --- Client handshake simulation ----------------------------------------
function protoLabel(proto) {
  return {
    "SSLv3": "SSL 3.0", "TLSv1.0": "TLS 1.0", "TLSv1.1": "TLS 1.1",
    "TLSv1.2": "TLS 1.2", "TLSv1.3": "TLS 1.3",
  }[proto] || proto || "—";
}

function renderClientSims(sims) {
  const wrap = document.createElement("div");
  wrap.className = "clients";

  const note = document.createElement("p");
  note.className = "clients-note";
  note.textContent =
    "How reference clients would handshake with this server, derived from its " +
    "measured protocols, cipher suites and key-exchange groups. The negotiated " +
    "cipher uses each client's preference order (the server's own ordering is not probed).";
  wrap.appendChild(note);

  const list = document.createElement("div");
  list.className = "client-list";
  sims.forEach((s) => list.appendChild(renderClientSim(s)));
  wrap.appendChild(list);
  return wrap;
}

function renderClientSim(s) {
  const row = document.createElement("div");
  const warned = s.connects && s.warnings && s.warnings.length;
  row.className = "client-row " + (s.connects ? (warned ? "warn" : "ok") : "bad");

  const head = document.createElement("div");
  head.className = "client-head";

  const id = document.createElement("div");
  id.className = "client-id";
  const nm = document.createElement("span");
  nm.className = "client-name";
  nm.textContent = s.name;
  const plat = document.createElement("span");
  plat.className = "client-platform";
  plat.textContent = s.platform;
  id.append(nm, plat);

  const verdict = document.createElement("span");
  verdict.className = "client-verdict pill " + (s.connects ? (warned ? "warn" : "ok") : "bad");
  verdict.textContent = s.connects
    ? `${protoLabel(s.protocol)}`
    : "No connection";
  head.append(id, verdict);
  row.appendChild(head);

  const detail = document.createElement("div");
  detail.className = "client-detail";
  if (s.connects) {
    const bits = [];
    if (s.cipher) bits.push(s.cipher);
    if (s.key_exchange_group) bits.push(s.key_exchange_group);
    bits.push(s.forward_secrecy ? "forward secrecy" : "no forward secrecy");
    detail.textContent = bits.join(" · ");
  } else {
    detail.textContent = s.incompatible_reason || "Incompatible with this server.";
  }
  row.appendChild(detail);

  if (warned) {
    const warns = document.createElement("div");
    warns.className = "client-warns";
    s.warnings.forEach((w) => {
      const t = document.createElement("span");
      t.className = "client-warn-tag";
      t.textContent = w;
      warns.appendChild(t);
    });
    row.appendChild(warns);
  }
  return row;
}

function sectionTitle(text) {
  const h = document.createElement("div");
  h.className = "section-title";
  h.textContent = text;
  return h;
}

function renderMeters(b) {
  const wrap = document.createElement("div");
  wrap.className = "verdict-meters";
  if (!b) return wrap;
  const rows = [
    ["Protocol", b.protocol_support],
    ["Key exchange", b.key_exchange],
    ["Cipher", b.cipher_strength],
    ["Certificate", b.certificate],
  ];
  rows.forEach(([label, val]) => {
    const m = document.createElement("div");
    m.className = "meter";
    const name = document.createElement("span");
    name.className = "meter-label";
    name.textContent = label;
    const track = document.createElement("span");
    track.className = "meter-track";
    const fill = document.createElement("span");
    fill.className = "meter-fill";
    fill.style.width = Math.max(0, Math.min(100, val)) + "%";
    track.appendChild(fill);
    const num = document.createElement("span");
    num.className = "meter-val";
    num.textContent = val;
    m.append(name, track, num);
    wrap.appendChild(m);
  });
  return wrap;
}

function renderSummary(host) {
  const wrap = document.createElement("div");
  wrap.className = "summary";

  const tile = (label, valueNode, accent) => {
    const t = document.createElement("div");
    t.className = "summary-tile" + (accent ? " " + accent : "");
    const l = document.createElement("div");
    l.className = "summary-label";
    l.textContent = label;
    const v = document.createElement("div");
    v.className = "summary-value";
    if (valueNode instanceof Node) v.appendChild(valueNode);
    else v.textContent = valueNode;
    t.append(l, v);
    wrap.appendChild(t);
  };

  const protos = (host.protocols || []).filter((p) => p.supported).map((p) => p.name);
  const best = protos.includes("TLSv1.3") ? "TLS 1.3"
    : protos.includes("TLSv1.2") ? "TLS 1.2"
    : (protos[protos.length - 1] || "—");
  tile("Best protocol", best);

  // Key exchange: show the negotiated group with a PQ badge when relevant.
  // "PQ available" counts only current (non-obsolete) post-quantum groups.
  if (host.kex_groups_checked && (host.key_exchange_groups || []).length) {
    const currentPq = host.key_exchange_groups.some(isCurrentPq);
    const kx = document.createElement("span");
    kx.textContent = host.preferred_kex_group || "—";
    if (host.negotiated_pq_kex) kx.appendChild(pqBadge("PQ"));
    else if (currentPq) kx.appendChild(pqBadge("PQ avail.", true));
    tile("Key exchange", kx, host.negotiated_pq_kex ? "good" : null);
  }

  tile("Forward secrecy", pill(host.forward_secrecy, "Yes", "No"));

  if (host.certificate) {
    const c = host.certificate;
    tile("Certificate key", `${c.key_type}${c.key_bits ? " · " + c.key_bits + "-bit" : ""}`);
    // Post-quantum certificate signature (tri-state).
    if (c.is_post_quantum === true) {
      tile("PQ certificate", pill(true, "Yes", ""));
    } else if (c.is_post_quantum === false) {
      tile("PQ certificate", document.createTextNode("Classical"));
    }
  }

  tile("HSTS", host.hsts ? pill(true, "Enabled", "") : document.createTextNode("Off"));

  // Browser root-program distrust (e.g. Chrome removing a CA).
  if (host.ca_distrust) {
    const d = host.ca_distrust;
    const prog = d.browser || "Browser";
    if (d.leaf_after_cutoff) {
      tile("Browser trust", pill(false, "", `Distrusted by ${prog}`), "bad");
    } else {
      tile("Browser trust", pill(false, "", `${prog} distrust pending`, true), "warn");
    }
  }
  return wrap;
}

// A "current" PQ group: post-quantum and not an obsolete pre-standard draft.
function isCurrentPq(g) {
  return g.post_quantum && !g.obsolete;
}

function pqBadge(text, soft) {
  const b = document.createElement("span");
  b.className = "pq-badge" + (soft ? " soft" : "");
  b.textContent = text;
  return b;
}

// Key-exchange ("supported groups") chips, post-quantum highlighted.
function renderKexGroups(host) {
  const wrap = document.createElement("div");
  wrap.className = "kex";

  const currentPq = host.key_exchange_groups.some(isCurrentPq);
  const obsoleteOnlyPq =
    !currentPq && host.key_exchange_groups.some((g) => g.post_quantum && g.obsolete);
  const note = document.createElement("p");
  note.className = "kex-note";
  if (host.negotiated_pq_kex) {
    note.innerHTML =
      `Negotiates <strong>${host.preferred_kex_group}</strong> — post-quantum key exchange ` +
      `(resists “harvest-now, decrypt-later”).`;
  } else if (currentPq && host.preferred_kex_group) {
    note.innerHTML =
      `Supports post-quantum key exchange, but prefers <strong>${host.preferred_kex_group}</strong> ` +
      `for a modern client.`;
  } else if (currentPq) {
    note.textContent =
      "Supports post-quantum key exchange; whether a modern client negotiates it could not be confirmed.";
  } else if (obsoleteOnlyPq) {
    note.textContent =
      "Only offers obsolete pre-standardisation PQ groups; current clients use a standardised hybrid like X25519MLKEM768.";
  } else {
    note.textContent = "Classical key exchange only — no post-quantum (hybrid) groups offered.";
  }
  wrap.appendChild(note);

  const chips = document.createElement("div");
  chips.className = "kex-chips";
  host.key_exchange_groups.forEach((g) => {
    const chip = document.createElement("span");
    let cls = "kex-chip";
    if (g.kind === "hybrid") cls += " hybrid";
    else if (g.kind === "pure-pq") cls += " purepq";
    if (g.preferred) cls += " preferred";
    chip.className = cls;
    chip.textContent = g.name;
    if (g.preferred) chip.title = "Preferred by the server for a modern client";
    if (g.obsolete) chip.appendChild(pqBadge("legacy", true));
    chips.appendChild(chip);
  });
  wrap.appendChild(chips);
  return wrap;
}

function renderFindings(findings) {
  const wrap = document.createElement("div");
  wrap.className = "findings";
  findings.forEach((f) => {
    const div = document.createElement("div");
    div.className = "finding " + f.severity;
    const sev = document.createElement("span");
    sev.className = "sev-dot " + f.severity;
    sev.textContent = f.severity;
    const t = document.createElement("div");
    t.className = "f-title";
    t.textContent = f.title;
    const d = document.createElement("div");
    d.className = "f-detail";
    d.textContent = f.detail;
    // Direct children so the two-column grid can lay title beside the badge
    // and let the detail span the full width beneath.
    div.append(sev, t, d);
    wrap.appendChild(div);
  });
  return wrap;
}

function renderCertificate(c, host) {
  const dl = document.createElement("dl");
  dl.className = "kv";
  const add = (k, v) => {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    if (v instanceof Node) dd.appendChild(v);
    else dd.textContent = v;
    dl.append(dt, dd);
  };
  add("Subject", c.subject);
  if (c.subject_alt_names && c.subject_alt_names.length) {
    add("Alt names", c.subject_alt_names.join(", "));
  }
  add("Issuer", c.issuer);
  add("Serial number", c.serial_number);
  add("Valid", pill(!c.is_expired && !c.is_not_yet_valid, "Yes", "No"));
  add("Hostname match", pill(c.hostname_matches, "Yes", "No"));
  const expText = `${new Date(c.not_after).toISOString().slice(0, 10)} (${c.days_until_expiry} days)`;
  add("Expires", c.is_expired ? pill(false, "", "Expired") : document.createTextNode(expText));
  add("Key", `${c.key_type}${c.key_bits ? " (" + c.key_bits + " bits)" : ""}`);
  add("Signature", c.weak_signature
    ? pill(false, "", c.signature_algorithm + " (weak)")
    : document.createTextNode(c.signature_algorithm));
  add("Self-signed", pill(!c.is_self_signed, "No", "Yes"));

  // --- Revocation information (endpoints published by the certificate) ---
  const endpoints = [];
  if (c.ocsp_urls && c.ocsp_urls.length) endpoints.push("OCSP");
  if (c.crl_urls && c.crl_urls.length) endpoints.push("CRL");
  add("Revocation", endpoints.length
    ? document.createTextNode(`Published via ${endpoints.join(" + ")}`)
    : pill(false, "", "None published"));

  // Validated live OCSP status (only shown when actually checked).
  const OCSP_TEXT = {
    good: "Good (not revoked)", revoked: "Revoked",
    unknown: "Unknown", unavailable: "Responder unavailable",
  };
  if (c.ocsp_status && OCSP_TEXT[c.ocsp_status]) {
    let statusNode;
    if (c.ocsp_status === "good") statusNode = pill(true, OCSP_TEXT.good, "");
    else if (c.ocsp_status === "revoked") statusNode = pill(false, "", OCSP_TEXT.revoked);
    else statusNode = pill(false, "", OCSP_TEXT[c.ocsp_status], true);
    add("OCSP status", statusNode);
  }
  if (c.ocsp_urls && c.ocsp_urls.length) add("OCSP responder", c.ocsp_urls[0]);
  if (c.crl_urls && c.crl_urls.length) add("CRL", c.crl_urls[0]);

  // --- OCSP stapling (Must-Staple requirement) ---
  add("OCSP stapling", c.must_staple
    ? pill(true, "Required (Must-Staple)", "")
    : document.createTextNode("Not required"));

  // --- Certificate Transparency ---
  add("Cert. Transparency", c.sct_count > 0
    ? pill(true, `${c.sct_count} SCT${c.sct_count === 1 ? "" : "s"} embedded`, "")
    : pill(false, "", "No embedded SCTs"));

  // --- DNS CAA (host-level) ---
  if (host && host.caa_checked) {
    if (host.caa_records && host.caa_records.length) {
      add("DNS CAA", host.caa_records.join("; "));
    } else {
      add("DNS CAA", pill(false, "", "None published"));
    }
  }

  // --- Post-quantum (certificate algorithm; tri-state) ---
  if (c.is_post_quantum === true) {
    add("Post-quantum", pill(true, "Yes (certificate algorithm)", ""));
  } else if (c.is_post_quantum === false) {
    add("Post-quantum", document.createTextNode("No (classical algorithms)"));
  }

  // --- Browser root-program distrust (chain-level) ---
  if (host && host.ca_distrust) {
    const d = host.ca_distrust;
    const prog = d.browser || "Browser";
    const cutoff = new Date(d.effective_date).toISOString().slice(0, 10);
    const txt = d.leaf_after_cutoff
      ? `Chains to ${d.ca_owner} (${d.root_name}); ${prog} rejects certificates `
        + `issued after ${cutoff}, so this one is untrusted — reissue from a trusted CA.`
      : `Chains to ${d.ca_owner} (${d.root_name}), being removed from ${prog}'s trust `
        + `store; certificates issued after ${cutoff} are untrusted. Valid for now; renew with a trusted CA.`;
    add("Browser trust", pill(false, "", txt, !d.leaf_after_cutoff));
  }

  add("SHA-256", c.sha256_fingerprint);
  return dl;
}

// --- Certificate chain (each cert individually inspectable) --------------
function roleLabel(role) {
  if (role === "leaf") return "Leaf";
  if (role === "intermediate") return "Intermediate";
  if (role === "root") return "Root";
  return "Certificate";
}

// A CA certificate whose key is ECDSA P-256 — Chrome stops trusting chains that
// include one from 2027-03-15. The leaf's own key is out of scope.
function isP256CaKey(c) {
  // Mirror the backend predicate (scoring._is_p256): prefer key_curve, and only
  // fall back to the key_type string for legacy payloads without key_curve, so
  // the UI pill and the server-side finding never disagree.
  const p256 = c.key_curve
    ? c.key_curve.toLowerCase() === "secp256r1"
    : c.key_type === "EC (secp256r1)";
  return !!c.is_ca && p256;
}

function renderChain(chain) {
  const wrap = document.createElement("div");
  wrap.className = "chain";
  chain.forEach((c) => wrap.appendChild(renderChainCert(c)));
  return wrap;
}

function renderChainCert(c) {
  const item = document.createElement("div");
  item.className = "chain-cert";

  const head = document.createElement("div");
  head.className = "chain-cert-head";
  head.setAttribute("role", "button");
  head.setAttribute("tabindex", "0");
  head.setAttribute("aria-expanded", "false");
  const toggle = () => {
    const open = item.classList.toggle("open");
    head.setAttribute("aria-expanded", open ? "true" : "false");
  };
  head.addEventListener("click", toggle);
  head.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      toggle();
    }
  });

  const role = document.createElement("span");
  role.className = "chain-role " + (c.chain_role || "");
  role.textContent = roleLabel(c.chain_role);

  const name = document.createElement("div");
  name.className = "chain-cert-name";
  name.textContent = c.subject;

  const meta = document.createElement("div");
  meta.className = "chain-cert-meta";
  meta.textContent = `${c.key_type}${c.key_bits ? " · " + c.key_bits + "-bit" : ""}`;

  head.append(role, name, meta);

  if (isP256CaKey(c)) {
    const warn = document.createElement("span");
    warn.className = "pill warn chain-flag";
    warn.textContent = "Chrome will distrust";
    warn.title = "ECDSA P-256 CA key — Chrome stops trusting these chains on 2027-03-15.";
    head.appendChild(warn);
  }

  const caret = document.createElement("span");
  caret.className = "caret";
  caret.textContent = "▸";
  head.appendChild(caret);
  item.appendChild(head);

  const cbody = document.createElement("div");
  cbody.className = "chain-cert-body";
  cbody.appendChild(renderChainCertDetail(c));
  item.appendChild(cbody);
  return item;
}

// Certificate-intrinsic detail only (host-level checks like CAA, live OCSP and
// the chain-wide distrust summary stay in the main Certificate section).
function renderChainCertDetail(c) {
  const dl = document.createElement("dl");
  dl.className = "kv";
  const add = (k, v) => {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    if (v instanceof Node) dd.appendChild(v);
    else dd.textContent = v;
    dl.append(dt, dd);
  };

  add("Role", roleLabel(c.chain_role));
  add("Type", c.is_ca ? "CA certificate" : "End-entity (leaf)");
  add("Subject", c.subject);
  if (c.subject_alt_names && c.subject_alt_names.length) {
    add("Alt names", c.subject_alt_names.join(", "));
  }
  add("Issuer", c.issuer);
  add("Serial number", c.serial_number);
  add("Valid", pill(!c.is_expired && !c.is_not_yet_valid, "Yes", "No"));
  const expText = `${new Date(c.not_after).toISOString().slice(0, 10)} (${c.days_until_expiry} days)`;
  add("Expires", c.is_expired ? pill(false, "", "Expired") : document.createTextNode(expText));
  add("Key", `${c.key_type}${c.key_bits ? " (" + c.key_bits + " bits)" : ""}`);
  if (isP256CaKey(c)) {
    add("Chrome trust", pill(false, "",
      "ECDSA P-256 CA key — untrusted by Chrome from 2027-03-15; reissue from a non-P-256 CA.",
      true));
  }
  add("Signature", c.weak_signature
    ? pill(false, "", c.signature_algorithm + " (weak)")
    : document.createTextNode(c.signature_algorithm));
  add("Cert. Transparency", c.sct_count > 0
    ? pill(true, `${c.sct_count} SCT${c.sct_count === 1 ? "" : "s"} embedded`, "")
    : document.createTextNode("No embedded SCTs"));
  add("SHA-256", c.sha256_fingerprint);
  return dl;
}

function renderProtocols(protocols) {
  const wrap = document.createElement("div");
  wrap.className = "proto-list";
  (protocols || []).forEach((p) => {
    const div = document.createElement("div");
    let cls = "proto no";
    if (p.supported) cls = "proto " + (p.secure ? "yes-secure" : "yes-insecure");
    div.className = cls;
    div.textContent = `${p.name} ${p.supported ? "✓" : "✕"}`;
    wrap.appendChild(div);
  });
  return wrap;
}

function renderCiphers(ciphers) {
  const list = document.createElement("div");
  list.className = "cipher-list";
  ciphers.forEach((c) => {
    const row = document.createElement("div");
    row.className = "cipher-row" + (c.strong ? "" : " weak");
    const name = document.createElement("div");
    name.className = "cipher-name";
    name.textContent = c.name;
    const tags = document.createElement("div");
    tags.className = "cipher-tags";
    const tag = (text, cls, label) => {
      const s = document.createElement("span");
      s.className = "cipher-tag" + (cls ? " " + cls : "");
      s.textContent = text;
      // Expand the one opaque abbreviation ("FS"): the table's column headers are gone.
      if (label) { s.title = label; s.setAttribute("aria-label", label); }
      tags.appendChild(s);
    };
    tag(c.protocol);
    tag(`${c.bits ?? "—"}-bit`);
    if (c.forward_secrecy) tag("FS", null, "Forward secrecy");
    tag(c.strong ? "strong" : "weak", c.strong ? "ok" : "warn");
    row.append(name, tags);
    list.appendChild(row);
  });
  return list;
}

// --- Shared-result view (public /s/{id} page) ---------------------------
async function loadSharedResult(shareId) {
  // Read-only mode: hide the scan form and show the shared results.
  el("intro").hidden = true;
  document.querySelector(".scan-form").hidden = true;
  setBusy(true);
  el("status-text").textContent = "Loading shared results…";
  try {
    const res = await fetch(`/api/shares/${encodeURIComponent(shareId)}`);
    const job = await res.json();
    setBusy(false);
    if (!res.ok) {
      showError(job.detail || "This shared result was not found or has expired.");
      return;
    }
    const banner = el("shared-note");
    if (banner) {
      let note = "Shared results";
      if (job.share_expires_at) {
        note += ` — expire ${new Date(job.share_expires_at).toLocaleString()}`;
      }
      banner.textContent = note;
      banner.hidden = false;
    }
    renderResults(job);
  } catch (_e) {
    setBusy(false);
    showError("Could not load the shared result.");
  }
}

function copyShareUrl() {
  const input = el("share-url");
  input.select();
  const done = () => {
    const btn = el("share-copy");
    const prev = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => (btn.textContent = prev), 1500);
  };
  if (navigator.clipboard) {
    navigator.clipboard.writeText(input.value).then(done, () => {
      document.execCommand("copy");
      done();
    });
  } else {
    document.execCommand("copy");
    done();
  }
}

function initTheme() {
  const btn = el("theme-toggle");
  if (!btn) return;
  const sync = () => {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    const label = isLight ? "Switch to dark mode" : "Switch to light mode";
    btn.setAttribute("aria-label", label);
    btn.setAttribute("title", label);
  };
  sync();
  btn.addEventListener("click", () => {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    const next = isLight ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("certainly_theme", next); } catch (_e) {}
    sync();
  });
}

function init() {
  initTheme();
  el("scan-btn").addEventListener("click", startScan);
  el("targets").addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") startScan();
  });
  el("share-copy").addEventListener("click", copyShareUrl);

  const match = window.location.pathname.match(/^\/s\/([^/]+)/);
  if (match) {
    loadSharedResult(decodeURIComponent(match[1]));
  } else {
    loadConfig();
  }
}

init();
