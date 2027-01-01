/**
 * ioc-watcher review endpoint (Cloudflare Worker) — the target of the links in the review emails.
 *
 *   GET  /p/<id>?t=sig          one IOC proposal: items, Approve / Deny, Edit (remove / add boxes)
 *   GET  /b?ids=a.b.c&t=sig     a batch: Approve all / Deny all
 *   GET  /c/<id>?t=sig          curator (vault) proposal: Approve / Deny (content stays on the laptop)
 *   POST same URL               the button press → verify sig → GitHub repository_dispatch "ioc-decision"
 *                               (curator: parked in KV for the laptop, never sent to GitHub)
 *   GET  /curator/decisions, POST /curator/ack   laptop API (Bearer CURATOR_SECRET)
 *
 * GET never changes anything, so mail scanners that pre-fetch links are harmless.
 * sig = first 32 hex of HMAC-SHA256(LINK_SECRET, "<kind>:<ids>") — produced by watcher/mailer.py.
 *
 * Secrets: LINK_SECRET, CURATOR_SECRET, GITHUB_TOKEN (fine-grained PAT: ioc-watcher → Contents read/write)
 * Vars:    GITHUB_REPO (owner/name)
 */

const ID = /^[a-f0-9]{6,32}$/;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/curator/")) return await curatorApi(request, env, url);
      const m = url.pathname.match(/^\/(p|c)\/([a-f0-9]{6,32})$/);
      let kind, ids;
      if (m) [kind, ids] = [m[1], m[2]];
      else if (url.pathname === "/b") [kind, ids] = ["b", url.searchParams.get("ids") || ""];
      else return page("IOC Watcher", "<p>Review endpoint. Open a link from a review email.</p>");

      const list = ids.split(".");
      if (!list.length || list.length > 500 || !list.every((i) => ID.test(i))) return page("Bad link", "<p>Malformed proposal id.</p>", 400);
      if (!(await verifySig(env, kind, ids, url.searchParams.get("t") || ""))) {
        return page("Link not valid", "<p>This link's signature doesn't check out. Use the link from the email as-is.</p>", 403);
      }
      if (request.method === "POST") return await decide(request, env, kind, list);
      if (kind === "p") return await viewOne(env, list[0], url);
      if (kind === "b") return await viewBatch(env, list, url);
      return viewCurator(list[0], url);
    } catch (e) {
      return page("Error", `<p>${esc(e.message || e)}</p>`, 500);
    }
  },
};

// ------------------------------------------------------------------ views
async function viewOne(env, id, url) {
  const { folder, p } = await loadProposal(env, id);
  if (!p) return page("Not found", `<p>Proposal <code>${id}</code> isn't in the repo.</p>`, 404);
  const head = `<h1>${esc(p.headline)}</h1>
    <p class="muted">→ <code>${esc(p.target_md)}</code> · ${esc(p.created?.slice(0, 10))} · ${p.items.length} items · <code>${id}</code></p>`;
  if (folder !== "pending") return page(p.headline, head + decided(p, folder));
  const reports = (p.reports || []).slice(0, 8).map((r) => `<li><a href="${esc(r.url || r.value)}">${esc(r.title)}</a> <span class="muted">${esc(r.source || "")}</span></li>`).join("");
  const rows = p.items.map((i) => `<tr><td>${esc(label(i.type))}</td><td class="mono">${esc(itemText(i))}</td><td class="muted">${esc(i.source || "")}</td></tr>`).join("");
  return page(p.headline, `${head}
    ${reports ? `<h3>Reporting</h3><ul>${reports}</ul>` : ""}
    <form method="post" action="${esc(url.pathname + url.search)}">
      <div class="bar"><button name="decision" value="approve" class="ok">✅ Approve</button>
      <button name="decision" value="deny" class="no">❌ Deny</button></div>
      <table>${rows}</table>
      ${p.overflow ? `<p class="muted">+${p.overflow} over the per-proposal cap were dropped.</p>` : ""}
      <details><summary>📝 Edit, then approve</summary>
        <label>Remove — one IOC per line<textarea name="remove" rows="5" placeholder="evil-domain[.]com"></textarea></label>
        <label>Add — one IOC per line<textarea name="add" rows="5" placeholder="1.2.3.4&#10;&lt;sha256&gt;"></textarea></label>
        <button name="decision" value="approve" class="ok">✏️ Approve with edits</button>
      </details>
    </form>`);
}

async function viewBatch(env, ids, url) {
  // One listing call per folder (the free plan allows 50 subrequests per request, so no per-proposal fetches).
  const where = {};
  for (const folder of ["pending", "approved", "archive/denied"]) {
    const r = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/contents/${folder}?ref=main`, { headers: gh(env) });
    if (r.ok) for (const f of await r.json()) where[f.name.replace(/\.json$/, "")] ??= folder;
  }
  const icon = { pending: "⏳", approved: "✅", "archive/denied": "❌" };
  const open = ids.filter((id) => where[id] === "pending").length;
  const rows = [];
  for (const id of ids) {
    rows.push(`<tr><td>${icon[where[id]] || "?"}</td><td><a href="${esc(await signedLink(env, "p", id, url.origin))}"><code>${id}</code></a></td>
      <td class="muted">${esc(where[id] || "not found")}</td></tr>`);
  }
  const bar = open
    ? `<form method="post" action="${esc(url.pathname + url.search)}" class="bar">
         <button name="decision" value="approve" class="ok">✅ Approve all ${open} pending</button>
         <button name="decision" value="deny" class="no">❌ Deny all ${open} pending</button></form>`
    : `<p>Everything in this batch has been decided.</p>`;
  return page("Review batch", `<h1>Batch review</h1><p class="muted">${ids.length} proposals · ${open} still pending.
    Details for each are in the email; open any id to check it first, or decide the lot.</p>${bar}<table>${rows.join("")}</table>`);
}

function viewCurator(id, url) {
  return page("Curator proposal", `<h1>Curator proposal <code>${id}</code></h1>
    <p>The full diff is on the laptop in Obsidian → <code>Curator Inbox</code>. Edit the proposed note there first if you like.</p>
    <form method="post" action="${esc(url.pathname + url.search)}" class="bar">
      <button name="decision" value="approve" class="ok">✅ Approve</button>
      <button name="decision" value="deny" class="no">❌ Deny</button></form>`);
}

function decided(p, folder) {
  const d = p.decision || {};
  return `<p class="done">${folder === "approved" ? "✅ Approved" : "❌ Denied"}${d.by ? ` by ${esc(d.by)}` : ""}${d.at ? ` · ${esc(d.at)}` : ""}</p>`;
}

// ------------------------------------------------------------------ decisions
async function decide(request, env, kind, ids) {
  const form = await request.formData();
  const decision = form.get("decision");
  if (decision !== "approve" && decision !== "deny") return page("Bad request", "<p>Unknown decision.</p>", 400);

  if (kind === "c") {
    await env.CURATOR.put(`d:${ids[0]}`, JSON.stringify({ id: ids[0], decision, user: "email", at: new Date().toISOString() }),
      { expirationTtl: 60 * 60 * 24 * 30 });
    return page("Recorded", `<p class="done">${decision === "approve" ? "✅ Approved" : "❌ Denied"} — the laptop applies it at its next sync (≤ 15 min while online).</p>`);
  }

  const remove = kind === "p" ? String(form.get("remove") || "").slice(0, 4000) : "";
  const add = kind === "p" ? String(form.get("add") || "").slice(0, 4000) : "";
  const res = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/dispatches`, {
    method: "POST",
    headers: gh(env),
    body: JSON.stringify({ event_type: "ioc-decision", client_payload: { proposal_ids: ids.join("."), decision, user: "email", remove, add } }),
  });
  if (res.status !== 204) {
    return page("GitHub refused", `<p>GitHub dispatch failed (${res.status}): ${esc((await res.text()).slice(0, 300))}</p><p>Go back and try again.</p>`, 502);
  }
  const verb = decision === "approve" ? (remove || add ? "✏️ Edited + approved" : "✅ Approved") : "❌ Denied";
  return page("Done", `<p class="done">${verb} ${ids.length > 1 ? `${ids.length} proposals` : `<code>${ids[0]}</code>`}.</p>
    <p class="muted">GitHub applies it in about a minute; approved intel lands in Obsidian at the laptop's next sync.</p>`);
}

// ------------------------------------------------------------------ curator laptop API
async function curatorApi(request, env, url) {
  const auth = request.headers.get("Authorization") || "";
  if (!env.CURATOR_SECRET || !safeEqual(auth, `Bearer ${env.CURATOR_SECRET}`)) return new Response("unauthorized", { status: 401 });
  if (request.method === "GET" && url.pathname === "/curator/decisions") {
    const { keys } = await env.CURATOR.list({ prefix: "d:" });
    const decisions = [];
    for (const k of keys) {
      const v = await env.CURATOR.get(k.name);
      if (v) decisions.push(JSON.parse(v));
    }
    return json({ decisions });
  }
  if (request.method === "POST" && url.pathname === "/curator/ack") {
    const { ids = [] } = await request.json();
    for (const id of ids) if (ID.test(id)) await env.CURATOR.delete(`d:${id}`);
    return json({ ok: true });
  }
  return new Response("not found", { status: 404 });
}

// ------------------------------------------------------------------ helpers
async function loadProposal(env, id) {
  for (const folder of ["pending", "approved", "archive/denied"]) {
    const r = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/contents/${folder}/${id}.json?ref=main`,
      { headers: { ...gh(env), Accept: "application/vnd.github.raw+json" } });
    if (r.ok) return { folder, p: await r.json() };
    if (r.status !== 404) throw new Error(`GitHub ${r.status} reading ${folder}/${id}.json`);
  }
  return { folder: null, p: null };
}

function gh(env) {
  return { ...(env.GITHUB_TOKEN ? { Authorization: `Bearer ${env.GITHUB_TOKEN}` } : {}), Accept: "application/vnd.github+json",
           "User-Agent": "ioc-watcher-worker", "X-GitHub-Api-Version": "2022-11-28" };
}

async function hmac(env, msg) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.LINK_SECRET || ""), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg)));
  return [...sig].map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
}

async function verifySig(env, kind, ids, t) {
  if (!env.LINK_SECRET) return false;
  return safeEqual(await hmac(env, `${kind}:${ids}`), t);
}

async function signedLink(env, kind, ids, origin) {
  return `${origin}/${kind}/${ids}?t=${await hmac(env, `${kind}:${ids}`)}`;
}

const LABELS = { ip: "IP", cidr: "CIDR", domain: "Domain", onion: "Onion", sha256: "SHA256", sha1: "SHA1", md5: "MD5", ssl_sha1: "SSL SHA1", cve: "CVE", report: "Report" };
const label = (t) => LABELS[t] || t;

function itemText(i) {
  if (i.type === "report") return i.title || i.value;
  if (i.type === "cve") return `${i.value} ${i.context || ""}${i.ransomware ? " ⚠️ransomware" : ""}`;
  const v = i.type === "domain" || i.type === "onion" ? i.value.replace(/\.(?=[^.]*$)/, "[.]") : i.type === "ip" ? i.value.replace(/\.(?=\d+$)/, "[.]") : i.value;
  return i.context ? `${v} · ${i.context.slice(0, 50)}` : v;
}

function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

function json(obj) {
  return new Response(JSON.stringify(obj), { headers: { "Content-Type": "application/json" } });
}

function page(title, body, status = 200) {
  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>${esc(title)} · IOC Watcher</title><style>
:root{color-scheme:light dark;--fg:#1c2330;--mu:#5b6472;--bd:#e3e6ea;--bg:#fff}
@media(prefers-color-scheme:dark){:root{--fg:#e6e9ee;--mu:#98a1ae;--bd:#2c333d;--bg:#14181d}}
body{font:15px/1.45 -apple-system,Segoe UI,Roboto,sans-serif;color:var(--fg);background:var(--bg);max-width:820px;margin:0 auto;padding:18px}
h1{font-size:20px;margin:0 0 4px}.muted{color:var(--mu);font-size:13px}.mono,code{font-family:Consolas,ui-monospace,monospace;font-size:13px}
table{border-collapse:collapse;width:100%;margin:10px 0}td{border-bottom:1px solid var(--bd);padding:5px 6px;vertical-align:top;word-break:break-all}
.bar{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0;position:sticky;top:0;background:var(--bg);padding:8px 0}
button{font-size:16px;padding:11px 18px;border-radius:8px;border:0;cursor:pointer;color:#fff}.ok{background:#1f883d}.no{background:#cf222e}
details{margin:14px 0;border:1px solid var(--bd);border-radius:8px;padding:10px}summary{cursor:pointer;font-weight:600}
label{display:block;margin:10px 0;font-size:13px}textarea{width:100%;box-sizing:border-box;font:13px Consolas,monospace;margin-top:4px;background:var(--bg);color:var(--fg);border:1px solid var(--bd);border-radius:6px}
.done{font-size:18px;font-weight:600}a{color:#2f81f7}
</style></head><body>${body}</body></html>`, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
}
