"""Nightly vault curator.

    python -m curator.run                         # full nightly pass (per config/curator.yml)
    python -m curator.run --job hygiene           # one job only: writeup | coverage | missing | hygiene |
                                                  #   detection | brief | crosslink
    python -m curator.run --job writeup --target "Threat Intel/Threat Actors → APT + Nation-State/APT29.md"
    python -m curator.run --plan                  # show what tonight's run would pick, run nothing
    python -m curator.run --decide <id> approve   # apply a decision locally (no email needed)
"""
from __future__ import annotations

import argparse
import os
import datetime as dt
import subprocess
import sys

from . import jobs, jobs_extra, store
from .common import REPO, cfg, load_env, log, state


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--job", choices=["writeup", "coverage", "missing", "hygiene", "detection", "brief", "crosslink"])
    ap.add_argument("--target", help="vault-relative page (writeup/coverage) or family name (missing)")
    ap.add_argument("--plan", action="store_true")
    ap.add_argument("--decide", nargs=2, metavar=("ID", "approve|deny"))
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    load_env()

    if a.decide:
        print(store.decide(a.decide[0], a.decide[1], "local"))
        return 0

    subprocess.run(["git", "-C", str(REPO), "pull", "--ff-only", "--quiet"], capture_output=True)
    n = cfg()["nightly"]
    hyg_day = dt.date.today().weekday() == n.get("hygiene_weekday", 6)
    plan = {
        "writeup": [a.target] if a.target and a.job == "writeup" else jobs.refresh_candidates(n["writeup_refresh"]),
        "coverage": [a.target] if a.target and a.job == "coverage" else jobs.coverage_candidates(n["coverage_gaps"]),
        "missing": ([(a.target, {"count": "?", "days": "?", "last_seen": "?"})] if a.target and a.job == "missing"
                    else jobs.missing_candidates(n["missing_pages"])),
        "hygiene": [True] if (hyg_day or a.job == "hygiene") else [],
        "crosslink": [True] if (hyg_day or a.job == "crosslink") else [],
        "detection": ([{"technique": a.target, **next((g for g in jobs_extra.technique_gaps() if g["technique"] == a.target),
                                                      {"actors": [], "related": [], "n_related": 0})}]
                      if a.target and a.job == "detection" else jobs_extra.detection_candidates(n.get("detection_ideas", 1))),
        "brief": [True] if (a.job == "brief" or jobs_extra.brief_due()) else [],
    }
    if a.job:
        plan = {k: (v if k == a.job else []) for k, v in plan.items()}
    log("plan: " + "; ".join(f"{k}={[x[0] if isinstance(x, tuple) else x["technique"] if isinstance(x, dict) else x for x in v]}" for k, v in plan.items()))
    if a.plan:
        return 0

    made = []
    runners = {"writeup": jobs.writeup, "coverage": jobs.coverage_gaps,
               "missing": lambda x: jobs.new_page(*x), "hygiene": lambda _x: jobs.hygiene(),
               "crosslink": lambda _x: jobs_extra.crosslink(), "detection": jobs_extra.detection_idea,
               "brief": lambda _x: jobs_extra.weekly_brief()}
    for job, items in plan.items():
        for item in items:
            try:
                store.last_blocked = False
                p = runners[job](item)
                if p is None and store.last_blocked:
                    log(f"{job} {item if not isinstance(item, dict) else item['technique']}: quarantined by AV — retrying once with stricter rules")
                    os.environ["CURATOR_AV_RETRY"] = "1"
                    try:
                        p = runners[job](item)
                    finally:
                        os.environ.pop("CURATOR_AV_RETRY", None)
            except Exception as e:  # noqa: BLE001 — one failed job must not stop the night
                log(f"{job} {item}: FAILED {type(e).__name__}: {str(e)[:300]}")
                continue
            if p:
                made.append(p)
                log(f"proposed {p['id']} {job}: {p['title']} — {p['summary'][:120]}")
    store.post_nightly(made)
    log(f"done: {len(made)} proposals")
    return 0


if __name__ == "__main__":
    sys.exit(main())
