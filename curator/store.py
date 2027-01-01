"""Curator proposals: local store + Obsidian inbox note + summary email + decision handling.

Content never leaves the laptop except as a short summary in the review email. Full diffs live in
<vault>/Curator Inbox/. The proposed page is an editable note: edit it in Obsidian before
approving and your edited version is what gets applied.
"""
from __future__ import annotations

import datetime as dt
import difflib
import os
import re
import uuid
from pathlib import Path

import requests

from .common import (PROPOSALS, cfg, frontmatter, load_json, log, save_json, sha, state, today,
                     vault_root)

last_blocked = False   # set when the last create() was quarantined by antivirus (run.py retries once)

ICON = {"writeup": "🧠", "new_page": "🆕", "coverage": "🧭", "hygiene": "🧹", "detection": "🎯", "brief": "📰",
        "crosslink": "🔗"}
LABEL = {"writeup": "Writeup refresh", "new_page": "New page", "coverage": "Coverage gaps", "hygiene": "Vault hygiene",
         "detection": "Detection idea", "brief": "Weekly brief", "crosslink": "Cross-links"}


def _inbox() -> Path:
    return vault_root() / cfg()["inbox_dir"]


def _note_paths(p: dict) -> tuple[Path, Path]:
    safe = re.sub(r'[\\/:*?"<>|#^\[\]]', "", p["title"])[:60]
    return (_inbox() / f"{p['id']} {LABEL[p['job']]} - {safe}.md", _inbox() / "proposed" / f"{p['id']}.md")


def safe_rel(rel: str) -> Path:
    v = vault_root().resolve()
    t = (v / rel).resolve()
    if v not in t.parents or t.suffix.lower() != ".md" or cfg()["inbox_dir"] in rel:
        raise ValueError(f"unsafe target {rel!r}")
    return t


# ------------------------------------------------------------------ create
def create(job: str, title: str, target_rel: str | None, new_content: str | None, summary: str,
           changes: list[str], edits: list[dict] | None = None, extra_md: str = "") -> dict:
    target = safe_rel(target_rel) if target_rel else None
    old = target.read_text(encoding="utf-8") if target and target.exists() else ""
    pid = uuid.uuid4().hex[:10]
    p = {"id": pid, "job": job, "title": title, "target_rel": target_rel, "created": dt.datetime.now().isoformat(timespec="seconds"),
         "base_sha256": sha(old) if target and target.exists() else None, "summary": summary, "changes": changes,
         "edits": edits or [], "status": "pending"}
    if new_content is not None:
        diff = list(difflib.unified_diff(old.splitlines(), new_content.splitlines(), "current", "proposed", lineterm="", n=2))
        p["stats"] = {"added": sum(1 for l in diff if l.startswith("+") and not l.startswith("+++")),
                      "removed": sum(1 for l in diff if l.startswith("-") and not l.startswith("---"))}
    else:
        diff, p["stats"] = [], {"added": 0, "removed": 0}
    note, proposed = _note_paths(p)
    note.parent.mkdir(parents=True, exist_ok=True)
    body = [f"---\ncurator_id: {pid}\njob: {job}\ntarget: \"[[{Path(target_rel).stem if target_rel else ''}]]\"\nstatus: pending\n---",
            f"# {ICON[job]} {LABEL[job]} — {title}", "",
            f"**Target:** `{target_rel or 'multiple files'}`  ", f"**Approve / deny:** review email `{pid}`", "",
            f"> {summary}", ""]
    if changes:
        body += ["## Changes", *[f"- {c}" for c in changes], ""]
    if new_content is not None:
        proposed.parent.mkdir(parents=True, exist_ok=True)
        proposed.write_text(new_content, encoding="utf-8")
        body += [f"## Proposed content", f"Full proposed page: [[{cfg()['inbox_dir']}/proposed/{pid}|proposed/{pid}]] — "
                 "**edit it before approving and your version is applied.**", "",
                 f"## Diff (+{p['stats']['added']} / −{p['stats']['removed']})", "```diff", *diff[:1500], "```"]
    if extra_md:
        body += ["", extra_md]
    note.write_text("\n".join(body) + "\n", encoding="utf-8")
    if new_content is not None and not _readable(proposed):
        # Real-time AV (e.g. Defender) quarantined the note: it quoted something that matches a malware signature.
        p["status"] = "blocked_av"
        log(f"{pid}: proposed note was quarantined by antivirus — not queued. Re-run the job; the prompt forbids "
            f"verbatim malware content, so a retry normally passes")
        note.unlink(missing_ok=True)
        try:
            proposed.unlink(missing_ok=True)
        except OSError:
            pass              # Defender removes it itself
        save_json(PROPOSALS / f"{pid}.json", p)
        global last_blocked
        last_blocked = True
        return None
    save_json(PROPOSALS / f"{pid}.json", p)
    return p


def _readable(f: Path) -> bool:
    import time
    time.sleep(2)             # give real-time scanning a moment
    try:
        f.read_text(encoding="utf-8")
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ email
def post(p: dict) -> None:
    from watcher import mailer
    if not mailer.configured():
        log(f"{p['id']}: email not configured — review in Obsidian only (or: python -m curator.run --decide {p['id']} approve)")
        return
    url = mailer.link("c", p["id"])
    stats = p.get("stats", {})
    lines = [p["summary"][:800], "", *[f"• {c[:200]}" for c in p["changes"][:8]]]
    if stats.get("added") or stats.get("removed"):
        lines.append(f"\n+{stats['added']} / −{stats['removed']} lines")
    if p.get("edits"):
        lines.append(f"{len(p['edits'])} edits")
    lines += ["", f"Full diff in Obsidian → {cfg()['inbox_dir']} (edit the proposed note before approving if you like).", "",
              f"Approve / deny: {url}"]
    e = mailer.esc
    html_body = (f'<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:640px">'
                 f'<h2>{ICON[p["job"]]} {e(LABEL[p["job"]])} — {e(p["title"])}</h2><p>{e(p["summary"][:800])}</p>'
                 f'<ul>{"".join(f"<li>{e(c[:200])}</li>" for c in p["changes"][:8])}</ul>'
                 f'<p style="color:#5b6472">Full diff in Obsidian → <code>{e(cfg()["inbox_dir"])}</code></p>'
                 f'<p><a href="{e(url)}" style="background:#1f6feb;color:#fff;padding:9px 14px;border-radius:6px;'
                 f'text-decoration:none">Approve / deny →</a></p></div>')
    try:
        mailer.send(f"IOC Watcher curator — {LABEL[p['job']]}: {p['title']}"[:180], "\n".join(lines), html_body)
        p["emailed"] = dt.datetime.now().isoformat(timespec="seconds")
        save_json(PROPOSALS / f"{p['id']}.json", p)
    except Exception as ex:  # noqa: BLE001
        log(f"{p['id']}: email failed {ex}")


def post_nightly(ps: list[dict]) -> None:
    """One email per curator run listing every new proposal (instead of one email each)."""
    from watcher import mailer
    if not ps:
        return
    if len(ps) == 1:
        return post(ps[0])
    if not mailer.configured():
        log(f"email not configured — {len(ps)} proposals are in Obsidian → {cfg()['inbox_dir']}")
        return
    e = mailer.esc
    text, html_rows = [f"{len(ps)} curator proposals tonight. Full diffs in Obsidian → {cfg()['inbox_dir']}.", ""], []
    for p in ps:
        url = mailer.link("c", p["id"])
        head = f"{ICON[p['job']]} {LABEL[p['job']]} — {p['title']}"
        text += [head, f"  {p['summary'][:300]}", f"  Approve / deny: {url}", ""]
        html_rows.append(f'<div style="margin:10px 0;padding:10px 12px;border:1px solid #e3e6ea;border-radius:8px">'
                         f'<div style="font-weight:600">{e(head)}</div><div style="color:#33404f;margin:4px 0">{e(p["summary"][:300])}</div>'
                         + "".join(f'<div style="color:#5b6472;font-size:13px">• {e(c[:160])}</div>' for c in p["changes"][:4])
                         + f'<a href="{e(url)}" style="color:#1f6feb">Approve / deny →</a></div>')
    html_body = (f'<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:660px">'
                 f'<h2>Vault curator — {len(ps)} proposals</h2><p style="color:#5b6472">Edit the proposed notes in '
                 f'<code>{e(cfg()["inbox_dir"])}</code> before approving if you like.</p>{"".join(html_rows)}</div>')
    try:
        mailer.send(f"IOC Watcher curator — {len(ps)} proposals ({today()})", "\n".join(text), html_body)
        stamp = dt.datetime.now().isoformat(timespec="seconds")
        for p in ps:
            p["emailed"] = stamp
            save_json(PROPOSALS / f"{p['id']}.json", p)
    except Exception as ex:  # noqa: BLE001
        log(f"nightly email failed {ex}")


def _finish_card(p: dict, status: str, note: str) -> None:
    """Decisions are recorded in the proposal + curator.log; no follow-up email."""


# ------------------------------------------------------------------ decisions
def fetch_decisions() -> list[dict]:
    url, secret = (os.environ.get("CURATOR_WORKER_URL") or os.environ.get("WORKER_URL")), os.environ.get("CURATOR_SECRET")
    if not (url and secret):
        return []
    r = requests.get(url.rstrip("/") + "/curator/decisions", headers={"Authorization": f"Bearer {secret}"}, timeout=20)
    r.raise_for_status()
    return r.json().get("decisions", [])


def ack(ids: list[str]) -> None:
    url, secret = (os.environ.get("CURATOR_WORKER_URL") or os.environ.get("WORKER_URL")), os.environ.get("CURATOR_SECRET")
    if ids and url and secret:
        requests.post(url.rstrip("/") + "/curator/ack", headers={"Authorization": f"Bearer {secret}"},
                      json={"ids": ids}, timeout=20).raise_for_status()


def decide(pid: str, decision: str, user: str = "you") -> str:
    p = load_json(PROPOSALS / f"{pid}.json", None)
    if not p or p.get("status") != "pending":
        return "unknown or already decided"
    note, proposed = _note_paths(p)
    st = state()
    if decision == "deny":
        p["status"] = "denied"
        if p["job"] == "new_page":
            st["missing_done"].append(p["title"])
        result, card = f"❌ Denied by {user}", "deny"
    else:
        result, card = _apply(p, proposed, user)
    p["decided"] = {"by": user, "at": dt.datetime.now().isoformat(timespec="seconds"), "result": result}
    save_json(PROPOSALS / f"{pid}.json", p)
    for f in (note, proposed):
        f.unlink(missing_ok=True)
    if p["job"] in ("writeup", "new_page") and p["status"] != "conflict":
        st["curated"][p["target_rel"]] = today()   # a conflict leaves the page eligible for the next run
    from .common import STATE_FILE
    save_json(STATE_FILE, st)
    _finish_card(p, card, result)
    log(f"{pid} {p['job']} {p['title']}: {result}")
    return result


def _apply(p: dict, proposed: Path, user: str) -> tuple[str, str]:
    if p["job"] in ("hygiene", "crosslink"):
        done = 0
        for e in p["edits"]:
            f = safe_rel(e["file"])
            if f.exists():
                t = f.read_text(encoding="utf-8")
                n = t.count(e["old"])
                if e.get("once") and n != 1:
                    continue          # page changed since the proposal; skip rather than guess
                if n >= 1:
                    f.write_text(t.replace(e["old"], e["new"], 1 if e.get("once") else -1), encoding="utf-8")
                    done += 1
        p["status"] = "approved"
        return f"✅ Approved by {user} — {done}/{len(p['edits'])} edits applied", "approve"
    target = safe_rel(p["target_rel"])
    current = target.read_text(encoding="utf-8") if target.exists() else ""
    if p["base_sha256"] and sha(current) != p["base_sha256"]:
        p["status"] = "conflict"
        return f"⚠️ {Path(p['target_rel']).name} changed since this was proposed — not applied (re-queued next run)", "conflict"
    if not proposed.exists() or not _readable(proposed):
        p["status"] = "conflict"
        return "⚠️ proposed note was deleted or quarantined by antivirus — nothing applied", "conflict"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(proposed.read_text(encoding="utf-8"), encoding="utf-8")
    p["status"] = "approved"
    if p["job"] == "coverage":
        rebuild_coverage_index()
    return f"✅ Approved by {user} — written to {p['target_rel']}", "approve"


def rebuild_coverage_index() -> None:
    c = cfg()
    v = vault_root()
    rows = []
    for f in sorted((v / c["coverage_dir"]).glob("*.md")):
        fm = frontmatter(f.read_text(encoding="utf-8"))
        rows.append(f"| [[{f.stem}]] | {fm.get('techniques', '?')} | {fm.get('covered', '?')} | {fm.get('partial', '?')} | "
                    f"**{fm.get('gaps', '?')}** | {fm.get('updated', '')} |")
    (v / c["coverage_index"]).write_text(
        "---\ntitle: 00 - Threat Coverage Gaps\ntags: [detection/coverage, detection/moc]\n---\n\n"
        "# Threat Coverage Gaps\n\nPer-actor ATT&CK coverage of the vault's rule notes, maintained by the ioc-watcher curator. "
        "Technique sets come from each actor's writeup; coverage comes from rule `mitre_techniques`.\n\n"
        "| Actor | Techniques | Covered | Partial | Gaps | Updated |\n|---|---|---|---|---|---|\n" + "\n".join(rows) + "\n",
        encoding="utf-8")


def process_decisions() -> int:
    """Called by vault_sync every 15 min: pull button clicks from the Worker and apply them."""
    try:
        ds = fetch_decisions()
    except Exception as e:  # noqa: BLE001
        log(f"decision fetch failed: {e}")
        return 0
    done = []
    for d in ds:
        decide(d["id"], d["decision"], d.get("user", "?"))
        done.append(d["id"])
    ack(done)
    return len(done)


def pending_targets() -> set[str]:
    out = set()
    for f in PROPOSALS.glob("*.json"):
        p = load_json(f, {})
        if p.get("status") == "pending":
            out.add(p.get("target_rel") or "")
            out.add(p.get("title", ""))
    return out
