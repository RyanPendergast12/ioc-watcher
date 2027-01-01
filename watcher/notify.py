"""Email one digest of every pending proposal that has not been emailed yet.

Runs after detect has committed pending/ so a link never points at a proposal missing from the repo.
Safe to re-run: emailed proposals carry an `emailed` key. `--all` re-sends every pending proposal
(e.g. a reminder for the backlog).
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict

from . import iocs, mailer
from .common import env, list_pending, log, proposal_path, now_iso, save_json, today

TYPE_LABEL = {"ip": "IP", "cidr": "CIDR", "domain": "Domain", "onion": "Onion", "sha256": "SHA256", "sha1": "SHA1",
              "md5": "MD5", "ssl_sha1": "SSL SHA1", "cve": "CVE", "report": "Report"}
KIND = {"iocs": ("🚨", "Family / actor IOCs"), "kev": ("🛡️", "CISA KEV"), "digest": ("📰", "Research digests"),
        "bucket": ("🗃️", "Raw intel buckets")}
ORDER = ["iocs", "kev", "digest", "bucket"]
BATCH = 120          # ids per "approve all" link (keeps URLs well under 8 KB)
PREVIEW = 4          # items previewed per proposal in the email
COMPACT_OVER = 25    # more proposals than this → one table row each (Gmail clips emails over ~100 KB)


def item_line(i: dict) -> str:
    t = i["type"]
    if t == "report":
        return f"📄 {i.get('title', '')[:90]} — {i.get('source', '')}"
    if t == "cve":
        return f"{i['value']} {i.get('context', '')[:70]}" + (" ⚠️ransomware" if i.get("ransomware") else "")
    ctx = i.get("context", "")
    return f"{TYPE_LABEL.get(t, t)} {iocs.defang(i['value'], t)}" + (f" · {ctx[:40]}" if ctx else "")


def counts(p: dict) -> str:
    c = Counter(TYPE_LABEL.get(i["type"], i["type"]) for i in p["items"])
    return ", ".join(f"{v} {k}" for k, v in c.most_common())


def batch_links(ids: list[str]) -> list[tuple[str, str]]:
    out = []
    for n in range(0, len(ids), BATCH):
        chunk = ids[n:n + BATCH]
        label = f"Review all {len(chunk)}" if len(ids) <= BATCH else f"Review batch {n // BATCH + 1} ({len(chunk)})"
        out.append((label, mailer.link("b", ".".join(chunk))))
    return out


def build(props: list[dict]) -> tuple[str, str, str]:
    groups: dict[str, list[dict]] = defaultdict(list)
    for p in props:
        groups[p.get("kind") if p.get("kind") in KIND else "iocs"].append(p)
    total_items = sum(len(p["items"]) for p in props)
    subject = f"IOC Watcher — {len(props)} proposal{'s' * (len(props) != 1)} to review ({today()})"
    all_ids = [p["id"] for k in ORDER for p in groups.get(k, [])]

    text = [f"{len(props)} proposals · {total_items} items waiting for review.", ""]
    for label, url in batch_links(all_ids):
        text.append(f"{label}: {url}")
    h = ['<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:680px;margin:auto;color:#1c2330">',
         f'<h2 style="margin:0 0 4px">IOC Watcher — {len(props)} to review</h2>',
         f'<p style="margin:0 0 16px;color:#5b6472">{total_items} items · {today()} · nothing reaches the vault until you approve</p>',
         '<p>' + " ".join(f'<a href="{mailer.esc(u)}" style="display:inline-block;background:#1f6feb;color:#fff;padding:9px 14px;'
                          f'border-radius:6px;text-decoration:none;margin:0 6px 6px 0">{mailer.esc(l)}</a>'
                          for l, u in batch_links(all_ids)) + '</p>']

    compact = len(props) > COMPACT_OVER
    for k in ORDER:
        ps = groups.get(k)
        if not ps:
            continue
        icon, label = KIND[k]
        text += ["", f"== {icon} {label} ({len(ps)}) =="]
        h.append(f'<h3 style="margin:22px 0 6px;border-bottom:1px solid #e3e6ea;padding-bottom:4px">{icon} {label} ({len(ps)})</h3>')
        if compact:
            h.append('<table style="border-collapse:collapse;font-size:13px;width:100%">')
            for p in ps:
                url = mailer.link("p", p["id"])
                name = p["target_md"].rsplit("/", 1)[-1].removesuffix(".md")
                text.append(f"* {p['created'][:10]} {name} — {counts(p)}  {url}")
                h.append(f'<tr><td style="color:#8a93a0;padding:2px 6px">{p["created"][5:10]}</td>'
                         f'<td style="padding:2px 6px"><a href="{mailer.esc(url)}">{mailer.esc(name)}</a></td>'
                         f'<td style="color:#5b6472;padding:2px 6px">{mailer.esc(counts(p))}</td></tr>')
            h.append('</table>')
            continue
        for p in ps:
            url = mailer.link("p", p["id"])
            preview = [item_line(i) for i in p["items"][:PREVIEW]]
            more = len(p["items"]) - len(preview)
            text += ["", f"* {p['headline']} [{p['created'][:10]}]", f"  → {p['target_md']}", f"  {counts(p)}",
                     *[f"    {l}" for l in preview], *([f"    … +{more} more"] if more > 0 else []), f"  Review: {url}"]
            h.append(
                '<div style="margin:10px 0;padding:10px 12px;border:1px solid #e3e6ea;border-radius:8px">'
                f'<div style="font-weight:600">{mailer.esc(p["headline"])} '
                f'<span style="color:#8a93a0;font-weight:400">· {mailer.esc(p["created"][:10])}</span></div>'
                f'<div style="color:#5b6472;font-size:13px">→ {mailer.esc(p["target_md"])} · {mailer.esc(counts(p))}</div>'
                '<div style="font-family:Consolas,monospace;font-size:12px;color:#33404f;margin:6px 0">'
                + "<br>".join(mailer.esc(l) for l in preview)
                + (f"<br>… +{more} more" if more > 0 else "") + '</div>'
                f'<a href="{mailer.esc(url)}" style="color:#1f6feb">Review · approve · edit →</a></div>')
    h.append('<p style="color:#8a93a0;font-size:12px;margin-top:24px">Links open a review page; nothing changes until you '
             'press a button there. Approved items reach Obsidian within ~15 min of the laptop being online.</p></div>')
    return subject, "\n".join(text) + "\n", "\n".join(h)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="include proposals that were already emailed")
    ap.add_argument("--print", action="store_true", help="print the email instead of sending it")
    a = ap.parse_args(argv)
    if not mailer.configured() and not a.print:
        log("email not configured (SMTP_USER / SMTP_PASS / WORKER_URL / LINK_SECRET); nothing sent")
        return 0
    props = [p for p in list_pending() if a.all or not p.get("emailed")]
    if not props:
        log("no new proposals to email")
        return 0
    subject, text, html_body = build(props)
    if a.print:
        sys.stdout.reconfigure(encoding="utf-8")
        print(subject, "\n", text)
        print(f"[html {len(html_body) // 1024} KB]")
        return 0
    mailer.send(subject, text, html_body)
    stamp = now_iso()
    for p in props:
        p["emailed"] = stamp
        save_json(proposal_path(p["id"]), p)
    log(f"emailed {len(props)} proposals")
    return 0


if __name__ == "__main__":
    sys.exit(main())
