"""Apply an Approve / Deny / Edit decision delivered by repository_dispatch.

Sent by the Cloudflare Worker after a button press on an emailed review page.
Payload (github.event.client_payload, passed in the PAYLOAD env var as JSON):
    {proposal_ids: [..] | proposal_id, decision: approve|deny, user,
     remove: "lines…", add: "lines…"}          # remove/add only for a single-proposal Edit → Approve
"""
from __future__ import annotations

import argparse
import json
import sys

from . import iocs, mailer
from .common import APPROVED, DENIED, env, load_json, log, now_iso, proposal_path, save_json


def _lines(text: str) -> list[str]:
    return [l.strip().strip("`- ") for l in (text or "").splitlines() if l.strip()]


def apply_edits(p: dict, remove: str, add: str, user: str) -> dict:
    rm = {iocs.normalize(v, iocs.classify_value(v) or "domain") for v in _lines(remove)}
    rm |= {v.lower() for v in _lines(remove)}
    before = len(p["items"])
    p["items"] = [i for i in p["items"] if i["value"].lower() not in rm and i["value"] not in rm]
    added = 0
    existing = {i["value"] for i in p["items"]}
    for raw in _lines(add):
        t = iocs.classify_value(raw)
        if not t:
            continue
        v = iocs.normalize(raw, t)
        if t == "url":
            h = iocs.host_of(v)
            if not h:
                continue
            t, v = ("ip" if iocs.IPV4_RE.fullmatch(h) else "domain"), h
        if v in existing:
            continue
        existing.add(v)
        p["items"].append({"type": t, "value": v, "source": f"manual ({user})", "context": "", "ref": ""})
        added += 1
    p["edit"] = {"removed": before - (len(p["items"]) - added), "added": added}
    return p


def payload_ids(payload: dict) -> list[str]:
    raw = payload.get("proposal_ids") or [payload.get("proposal_id", "")]
    if isinstance(raw, str):
        raw = raw.split(".")
    return [str(i) for i in raw if str(i).isalnum()][:500]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report-failure", action="store_true")
    ap.add_argument("--ids-only", action="store_true", help="print the approved ids (for the publish step)")
    a = ap.parse_args(argv)
    payload = json.loads(env("PAYLOAD") or "{}")
    ids = payload_ids(payload)
    decision = payload.get("decision")
    user = str(payload.get("user", "email"))[:64]

    if a.ids_only:
        print(" ".join(ids))
        return 0
    if a.report_failure:
        run = f"https://github.com/{env('GITHUB_REPOSITORY')}/actions/runs/{env('GITHUB_RUN_ID')}"
        if mailer.configured():
            mailer.send(f"IOC Watcher — apply FAILED ({decision} {len(ids)})",
                        f"Applying {decision} to {', '.join(ids[:20])} failed.\nRun log: {run}\n"
                        "The proposals are still pending; the links in the original email can be used again.")
        return 0
    if decision not in ("approve", "deny"):
        log(f"bad decision {decision!r}")
        return 1

    single_edit = len(ids) == 1 and decision == "approve" and (payload.get("remove") or payload.get("add"))
    done = 0
    for pid in ids:
        src = proposal_path(pid)
        p = load_json(src, None)
        if p is None:
            log(f"proposal {pid} not pending (already decided?)")
            continue
        if single_edit:
            p = apply_edits(p, payload.get("remove", ""), payload.get("add", ""), user)
        p["status"] = "approved" if decision == "approve" else "denied"
        p["decision"] = {"by": user, "at": now_iso(), **({"batch": len(ids)} if len(ids) > 1 else {})}
        dest = proposal_path(pid, APPROVED if decision == "approve" else DENIED)
        save_json(dest, p)
        src.unlink()
        done += 1
        log(f"{pid} -> {dest}")
    log(f"{decision}: {done}/{len(ids)} applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())
