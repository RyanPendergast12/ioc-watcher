"""Curator jobs added 2027-01: detection ideas, weekly threat brief, cross-linker. Each returns a proposal or None."""
from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from pathlib import Path

from . import store
from .common import (LOCAL, STATE_FILE, TCODE, cfg, coverage, load_json, log, parse_output, profile_pages,
                     rules_index, run_claude, save_json, state, today, vault_root, words)
from .jobs import HOUSE_RULES, OUTPUT_FMT

ACTOR_HINTS = ("Threat Actors", "Malware Families")


def _save_state(st: dict) -> None:
    save_json(STATE_FILE, st)


# ------------------------------------------------------------------ 5. detection ideas
def technique_gaps(limit: int | None = None) -> list[dict]:
    """ATT&CK techniques cited by tracked actor / malware pages that no active rule covers exactly.

    Ranked by how many tracked pages cite the technique (a gap shared by 6 actors beats one used by 1),
    then by whether a related (same parent) rule exists to extend (cheaper to close)."""
    v = vault_root()
    rules = [r for r in rules_index(v) if r.status not in ("deprecated", "retired")]
    users: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for pg in profile_pages():
        if not any(h in pg.rel for h in ACTOR_HINTS):
            continue
        f = v / pg.rel
        if not f.exists():
            continue
        for t in set(TCODE.findall(f.read_text(encoding="utf-8", errors="replace"))):
            users[t].append((pg.title, pg.rel))
    cov = coverage(list(users), rules)
    gaps = [{"technique": t, "actors": sorted(users[t]), "related": c["related"], "n_related": c["n_related"]}
            for t, c in cov.items() if c["n_exact"] == 0]
    gaps.sort(key=lambda g: (-len(g["actors"]), -g["n_related"], g["technique"]))
    return gaps[:limit] if limit else gaps


def detection_candidates(n: int) -> list[dict]:
    st = state()
    busy = store.pending_targets()
    out = []
    for g in technique_gaps():
        if g["technique"] in st["drafted"] or any(g["technique"] in b for b in busy):
            continue
        out.append(g)
        if len(out) >= n:
            break
    return out


def detection_idea(g: dict):
    t = g["technique"]
    c = cfg()
    actors = "\n".join(f"- [[{title}]] (`{rel}`)" for title, rel in g["actors"][:12])
    related = ", ".join(f"[[{r}]]" for r in g["related"]) or "none"
    rel = f"{c.get('detection_ideas_dir', 'Detection/Detection Ideas')}/{t} - Detection Idea.md"
    prompt = f"""Draft a **detection idea note** for MITRE ATT&CK **{t}**.

You are in an Obsidian vault. Detection rule notes live in `{c['rules_dir']}` (frontmatter: title, rule_id,
mitre_techniques, threat_actors, platform, query_language). No active rule lists {t} in `mitre_techniques`.
Rules covering a related (same parent) technique, which may be extendable: {related}

Tracked actor / malware pages that cite {t} (read them for the concrete procedures):
{actors}

Write a note a detection engineer can pick up and build from:
1. Look up the technique name (attack.mitre.org). Summarise how THESE actors perform it, quoting the procedure
   from each page (command lines, tools, file paths, registry keys) — not generic ATT&CK text.
2. Telemetry required: event IDs / tables (e.g. DeviceProcessEvents, SecurityEvent 4688, Sysmon 1/11/13,
   CloudTrail, Okta) and which fields carry the signal.
3. Detection logic: a Sigma-style rule sketch AND a KQL (Microsoft Defender / Sentinel) query. Mark anything
   untested as a sketch. Prefer behaviour over IOCs.
4. Expected false positives and tuning ideas; severity / confidence suggestion.
5. Test plan: Atomic Red Team test(s) for {t} if they exist (name the atomic), or a manual reproduction.
6. "Extend instead?" — if a related rule above could be widened to cover this, say how.

Start with YAML frontmatter exactly like:
---
title: {t} - Detection Idea
technique: {t}
status: idea
verified: draft
actors: [<actor titles>]
created: {today()}
updated: {today()}
tags: [detection/idea, ttp/{t}]
---

Facts only; cite sources inline. Do not save files.
{OUTPUT_FMT.format(path_line="")}"""
    out = parse_output(run_claude(prompt, f"detection-{t}"))
    st = state()
    st["drafted"][t] = today()
    _save_state(st)
    if not out["page"]:
        log(f"detection idea {t}: no output")
        return None
    return store.create("detection", f"{t} ({len(g['actors'])} tracked actors)", rel, out["page"],
                        out["summary"] or f"Detection idea for uncovered technique {t}", out["changes"])


# ------------------------------------------------------------------ 6. weekly threat brief
def brief_due() -> bool:
    st, c = state(), cfg()
    wk = dt.date.today().isocalendar()
    rel = _brief_rel(wk)
    return (dt.date.today().weekday() == c["nightly"].get("brief_weekday", 0)
            and st.get("last_brief") != f"{wk[0]}-W{wk[1]:02d}" and not (vault_root() / rel).exists())


def _brief_rel(wk) -> str:
    return f"{cfg().get('brief_dir', 'Threat Intel/Weekly Briefs')}/{wk[0]}-W{wk[1]:02d}.md"


def weekly_brief():
    v, c = vault_root(), cfg()
    since = (dt.date.today() - dt.timedelta(days=7)).isoformat()
    ledger = load_json(LOCAL / "applied.json", {})
    touched: dict[str, int] = defaultdict(int)
    for e in ledger.values():
        if e.get("at", "")[:10] >= since:
            touched[e["target"]] += int(e.get("written", 0))
    feeds = sorted(p.relative_to(v).as_posix() for p in (v / "Threat Intel" / "Intel Feed").glob("*.md") if p.stem >= since)
    wk = dt.date.today().isocalendar()
    rel = _brief_rel(wk)
    gaps = technique_gaps(8)
    prompt = f"""Write the **weekly threat brief** for ISO week {wk[0]}-W{wk[1]:02d} (the 7 days since {since}).

You are in an Obsidian threat-intel vault. Inputs (read them):
- Daily research digests: {', '.join(f'`{f}`' for f in feeds) or 'none this week'}
- Pages that received newly approved intel this week (lines added): {', '.join(f'`{t}` (+{n})' for t, n in sorted(touched.items(), key=lambda x: -x[1])[:25]) or 'none'}
  Read the `## IOC Watcher` section at the bottom of each for what was added.
- `Vulnerability Management/CISA KEV.md` — entries dated this week.
- Top uncovered ATT&CK techniques across tracked actors: {', '.join(f"{g['technique']} ({len(g['actors'])} actors)" for g in gaps) or 'n/a'}

Structure:
1. **TL;DR** — 3-5 bullets, the things that matter most this week.
2. **Top stories** — the 3-6 most significant reports: what happened, who, why it matters; link the vault page
   as [[wikilink]] when one exists, and the source URL.
3. **Actor / malware activity** — per touched page: one line on what's new.
4. **Vulnerabilities** — new KEV entries worth acting on (ransomware-linked first).
5. **Detection takeaways** — concrete hunts or rule changes suggested by this week's reporting, tied to the
   uncovered techniques above where relevant.
6. **Pages that need a refresh** — vault pages now out of date given this week's reporting.

Start with YAML frontmatter:
---
title: Weekly Threat Brief {wk[0]}-W{wk[1]:02d}
week: {wk[0]}-W{wk[1]:02d}
created: {today()}
updated: {today()}
tags: [threat-intel/brief]
---

Only use what the inputs and their linked sources support; cite sources. If there is genuinely nothing this
week, reply NO_CHANGE. Do not save files.
{OUTPUT_FMT.format(path_line="")}"""
    out = parse_output(run_claude(prompt, f"brief-{wk[0]}W{wk[1]:02d}"))
    st = state()
    st["last_brief"] = f"{wk[0]}-W{wk[1]:02d}"
    _save_state(st)
    if out.get("no_change") or not out["page"]:
        log("weekly brief: nothing to report")
        return None
    return store.create("brief", f"{wk[0]}-W{wk[1]:02d}", rel, out["page"],
                        out["summary"] or "Weekly threat brief", out["changes"])


# ------------------------------------------------------------------ 7. cross-linker (no LLM)
_MASKS = [re.compile(p, re.S | re.M) for p in (
    r"\A---\n.*?\n---\n",          # frontmatter
    r"```.*?```",                  # code blocks
    r"`[^`\n]*`",                  # inline code
    r"\[\[[^\]]*\]\]",             # wikilinks
    r"\[[^\]\n]*\]\([^)\n]*\)",    # markdown links
    r"https?://\S+",               # bare URLs
    r"^#{1,6} .*$",                # headings
    r"^>\s*\[!.*$",                # callout titles
)]


def _masked(text: str) -> str:
    cut = text.find("\n## IOC Watcher")
    if cut >= 0:
        text = text[:cut] + " " * (len(text) - cut)
    for rx in _MASKS:
        text = rx.sub(lambda m: " " * len(m.group(0)), text)
    return text


def _names() -> list[tuple[str, str, str]]:
    """(name, target title, target rel) — titles plus distinctive aliases, longest first."""
    out, seen = [], set()
    for pg in profile_pages():
        for n in {pg.title, *pg.aliases}:
            n = n.strip()
            # distinctive only: ≥5 chars, or contains a digit (APT29, TA505), and not all lowercase
            if (len(n) < 5 and not re.search(r"\d", n)) or n.islower() or n in seen:
                continue
            seen.add(n)
            out.append((n, pg.title, pg.rel))
    return sorted(out, key=lambda x: -len(x[0]))


def crosslink():
    v, c = vault_root(), cfg()
    names = _names()
    per_page, cap = c.get("crosslink_per_page", 5), c.get("crosslink_max", 150)
    edits, lines = [], []
    for f in sorted((v / "Threat Intel").rglob("*.md")):
        rel = f.relative_to(v).as_posix()
        if any(x in rel for x in ("Raw Threat Intel", "Intel Feed", "Weekly Briefs", c["inbox_dir"])):
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        masked, own, done = _masked(text), f.stem, 0
        linked = {m.lower() for m in re.findall(r"\[\[([^\]|#]+)", text)}
        taken: list[tuple[int, int]] = []
        for name, title, _trel in names:
            if done >= per_page or title == own or title.lower() in linked:
                continue
            m = re.search(rf"(?<![\w\[/.-]){re.escape(name)}(?![\w\]-])", masked)
            if not m or any(a < m.end() and m.start() < b for a, b in taken):
                continue
            s, e = m.start(), m.end()
            # unique snippet around the mention so the edit lands on exactly this occurrence
            for pad in (12, 25, 45, 80):
                a, b = max(0, s - pad), min(len(text), e + pad)
                snip = text[a:b]
                if text.count(snip) == 1:
                    break
            else:
                continue
            link = f"[[{title}]]" if name == title else f"[[{title}|{name}]]"
            new = snip[: s - a] + link + snip[e - a:]
            edits.append({"file": rel, "old": snip, "new": new, "once": True})
            lines.append(f"- `{rel}`: {name} → {link}")
            taken.append((s, e))
            linked.add(title.lower())
            done += 1
        if len(edits) >= cap:
            break
    st = state()
    st["last_crosslink"] = today()
    _save_state(st)
    if not edits:
        return None
    pages = len({e["file"] for e in edits})
    md = "## Proposed links (first unlinked mention on each page)\n" + "\n".join(lines) + "\n"
    return store.create("crosslink", f"Week of {today()}", None, None,
                        f"{len(edits)} unlinked mentions of profile pages across {pages} pages → wikilinks",
                        [], edits=edits, extra_md=md)
