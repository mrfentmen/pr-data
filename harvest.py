#!/usr/bin/env python3
"""Harvest pull requests and merges from 10 large public repos into a
training dataset, incrementally, on a schedule.

Layout: data/1/ ... data/10/, one folder per source repo. Rows carry
no repo name, no URL, no author or reviewer identity: prompt, diff,
critique, and the merged/rejected label only.

The source list comes from the PR_REPOS environment variable
(comma-separated, order = folders 1-10) so it never lands in the repo.
Each run takes the next few folders in rotation and appends closed PRs
it has not seen. State lives in state.json (PR numbers per folder).
"""
import json, os, re, subprocess, sys, time, urllib.request, urllib.error

REPOS = [r.strip() for r in os.environ.get("PR_REPOS", "").split(",") if r.strip()]
FOLDERS_PER_RUN = 3
PRS_PER_FOLDER = 6  # split: half fresh, half backfill siphon
PATCH_CAP = 20000
SHARD_CAP = 1 * 1024 * 1024  # roll to a new numbered part file past 1 MB,
# so every file stays small enough to open and read on GitHub.
# A single row bigger than the cap gets a part to itself.
ROOT = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(ROOT, "state.json")
HARVEST_TOKEN = os.environ.get("HARVEST_TOKEN")
TOKEN = HARVEST_TOKEN or os.environ.get("GITHUB_TOKEN")
# With a personal token (5000 calls/hr) every folder is hit every run;
# with the workflow token (1000/hr) folders rotate 3 at a time.
ALL_FOLDERS = bool(HARVEST_TOKEN)

# Harvested PR text can contain live credentials people committed by
# accident. GitHub push protection rejects any push carrying one, which
# wedges the harvest on the same PR forever (state never lands, so the
# same row is re-harvested every run). Redact secret-shaped strings
# before a row is written. The row keeps its shape; the credential
# does not survive.
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"hf_[A-Za-z0-9]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    # New Google auth keys (AQ.Ab..., bound to a service account)
    # wedged the harvest 2026-12-26, data/20. AIza pattern misses them.
    re.compile(r"AQ\.[A-Za-z0-9_\-]{20,}"),
    re.compile(r"GOCSPX[-\w]*"),
    re.compile(r"[A-Za-z0-9_\-]+\.apps\.googleusercontent\.com"),
    # Bare Google OAuth client ID (numeric prefix, no domain).
    re.compile(r"\b\d{6,}-[A-Za-z0-9_]{16,}\b"),
    # Credential assignments, including camelCase keys and
    # backslash-escaped quotes from JSON embedded in a patch.
    re.compile(r"(?i)((?:client[_\-]?(?:secret|id)|refresh[_\-]?token|access[_\-]?token|oauth[_\-]?(?:secret|token))(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)[^\"'\s,\}\]\\]{8,}"),
    re.compile(r"ya29\.[A-Za-z0-9_\-]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{15,}"),
    re.compile(r"npm_[A-Za-z0-9]{20,}"),
    re.compile(r"pypi-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{15,}"),
    re.compile(r"SG\.[A-Za-z0-9_\-]{15,}\.[A-Za-z0-9_\-]{15,}"),
    re.compile(r"EAACEdEose0cBA[A-Za-z0-9]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    # Notion integration tokens and Slack incoming webhook URLs
    # (wedged the harvest 2026-12-18, data/15).
    re.compile(r"(?:secret_|ntn_)[A-Za-z0-9]{20,}"),
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]{20,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{20,}"),
    re.compile(r'''(?i)((?:api[_\-]?key|secret|token|password|passwd)[\w\-]*?(?:\\?["'])?\s*[:=]\s*(?:\\?["'])?)[^"'\s,\}\]\\]{8,}'''),
    # Lark/Feishu application secrets wedged the harvest 2026-12-30,
    # data/43. The bare secret is a 32-char token with no prefix, so
    # catch it by its assignment name and by Lark/Feishu context, and
    # redact the cli_ app id that travels with it.
    re.compile(r"(?i)((?:(?:app|application)[_\-]?(?:secret|key)|appSecret)(?:\\?[\"'])?\s*[:=]\s*(?:\\?[\"'])?)[^\"'\s,\}\]\\]{8,}"),
    re.compile(r"(?i)(?:lark|feishu)[^\n]{0,120}?\b[A-Za-z0-9]{32}\b"),
    re.compile(r"\bcli_[A-Za-z0-9]{16,}\b"),
]

import base64 as _b64

def _decoded_is_secret(token):
    """Some PRs ship credentials base64/hex-encoded (decode("...")
    in source) to dodge scanners; GitHub push protection decodes
    them anyway and wedges the harvest. Decode long tokens and
    redact any whose plaintext looks like a credential."""
    candidates = []
    if re.fullmatch(r"[0-9a-fA-F]{40,}", token) and len(token) % 2 == 0:
        try:
            candidates.append(bytes.fromhex(token))
        except ValueError:
            pass
    if re.fullmatch(r"[A-Za-z0-9+/=_\-]{24,}", token):
        padded = token + "=" * (-len(token) % 4)
        for decoder in (_b64.b64decode, _b64.urlsafe_b64decode):
            try:
                candidates.append(decoder(padded, validate=False))
            except Exception:
                pass
    for raw in candidates:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if not text.isprintable():
            continue
        if "googleusercontent" in text or "GOCSPX" in text:
            return True
        if any(pat.search(text) for pat in SECRET_PATTERNS):
            return True
    return False

def redact(obj):
    if isinstance(obj, str):
        obj = re.sub(r"[A-Za-z0-9+/=_\-]{24,}",
                     lambda m: "<redacted-secret>"
                     if _decoded_is_secret(m.group(0)) else m.group(0),
                     obj)
        for pat in SECRET_PATTERNS:
            if pat.groups == 2:
                obj = pat.sub(r"\1<redacted-secret>\2", obj)
            elif pat.groups == 1:
                obj = pat.sub(r"\1<redacted-secret>", obj)
            else:
                obj = pat.sub("<redacted-secret>", obj)
        return obj
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items()}
    return obj


def api(path):
    if TOKEN:
        req = urllib.request.Request("https://api.github.com" + path)
        req.add_header("Authorization", "Bearer " + TOKEN)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("User-Agent", "pr-data-harvester")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            print(f"  ! HTTP {e.code}", file=sys.stderr)
            return None
    gh = os.path.expanduser(
        "~/workspace/custom-connectors/custom.legacy-github/bin/gh_api.py")
    r = subprocess.run([sys.executable, gh, "GET", path],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        print(f"  ! {r.stderr.strip()[:120]}", file=sys.stderr)
        return None
    return json.loads(r.stdout)

def harvest_pr(repo, n, listed=None):
    # In all-folders mode the list item carries title/body/merged_at,
    # so the detail call is skipped to fit the rate budget; additions
    # and deletions are summed from the files response instead.
    if listed is not None:
        detail = listed
    else:
        detail = api(f"/repos/{repo}/pulls/{n}")
        if not detail:
            return None
    files = api(f"/repos/{repo}/pulls/{n}/files?per_page=100")
    comments = api(f"/repos/{repo}/pulls/{n}/comments?per_page=100")
    reviews = api(f"/repos/{repo}/pulls/{n}/reviews?per_page=100")
    if files is None or comments is None or reviews is None:
        return None  # API failure: do not mark seen, retry next run
    return redact({
        "title": detail.get("title"), "body": detail.get("body"),
        "outcome": "merged" if detail.get("merged_at") else "closed_unmerged",
        "created_at": detail.get("created_at"),
        "closed_at": detail.get("closed_at"),
        "merged_at": detail.get("merged_at"),
        "additions": detail.get("additions") if detail.get("additions") is not None
                     else sum(f["additions"] for f in files),
        "deletions": detail.get("deletions") if detail.get("deletions") is not None
                     else sum(f["deletions"] for f in files),
        "changed_files": detail.get("changed_files") or len(files),
        "commits": detail.get("commits"),
        "files": [{
            "filename": f["filename"], "status": f["status"],
            "additions": f["additions"], "deletions": f["deletions"],
            "patch": (f.get("patch") or "")[:PATCH_CAP],
            "patch_truncated": len(f.get("patch") or "") > PATCH_CAP,
            "patch_missing": "patch" not in f,
        } for f in files],
        "review_comments": [{
            "path": c.get("path"), "body": c.get("body"),
            "diff_hunk": (c.get("diff_hunk") or "")[:4000],
            "created_at": c.get("created_at"),
        } for c in comments],
        "reviews": [{
            "state": r.get("state"), "body": r.get("body"),
            "submitted_at": r.get("submitted_at"),
        } for r in reviews],
    })

def reshard_existing(state):
    """One-time migration, safe to re-run: split any part file over
    SHARD_CAP into 1 MB parts, preserving row order. Legacy
    pr_dataset.jsonl files fold in at the front of their folder.
    Runs inside the workflow checkout, so a crash before the commit
    step leaves the repo untouched and the next run retries."""
    data_dir = os.path.join(ROOT, "data")
    if not os.path.isdir(data_dir):
        return
    for name in sorted(os.listdir(data_dir)):
        if not name.isdigit():
            continue
        folder_dir = os.path.join(data_dir, name)
        legacy = os.path.join(folder_dir, "pr_dataset.jsonl")
        parts = sorted(f for f in os.listdir(folder_dir)
                       if re.fullmatch(r"part-\d+\.jsonl", f))
        def splittable(f):
            path = os.path.join(folder_dir, f)
            if os.path.getsize(path) <= SHARD_CAP:
                return False
            with open(path, "rb") as fh:  # a lone giant row cannot split
                return sum(1 for line in fh if line.strip()) > 1
        oversize = any(splittable(f) for f in parts)
        if not oversize and not os.path.exists(legacy):
            continue
        sources = ([legacy] if os.path.exists(legacy) else []) + \
                  [os.path.join(folder_dir, f) for f in parts]
        tmp_paths, rows_in, rows_out = [], 0, 0
        out, out_size = None, 0
        for src in sources:
            with open(src, "rb") as fh:
                for line in fh:
                    if not line.strip():
                        continue
                    rows_in += 1
                    if out is None or (out_size > 0 and
                                       out_size + len(line) > SHARD_CAP):
                        if out:
                            out.close()
                        tmp = os.path.join(
                            folder_dir, f"part-{len(tmp_paths) + 1:04d}.jsonl.tmp")
                        tmp_paths.append(tmp)
                        out, out_size = open(tmp, "wb"), 0
                    out.write(line if line.endswith(b"\n") else line + b"\n")
                    out_size += len(line)
                    rows_out += 1
        if out:
            out.close()
        assert rows_in == rows_out, f"folder {name}: {rows_in} in, {rows_out} out"
        for src in sources:
            os.remove(src)
        for i, tmp in enumerate(tmp_paths, 1):
            os.replace(tmp, os.path.join(folder_dir, f"part-{i:04d}.jsonl"))
        state.setdefault("parts", {})[name] = max(len(tmp_paths), 1)
        print(f"folder {name}: resharded {rows_in} rows into "
              f"{len(tmp_paths)} parts")

def main():
    if not REPOS:
        print("PR_REPOS is empty", file=sys.stderr)
        return 1
    state = {"seen": {}, "cursor": 0, "total_rows": 0}
    if os.path.exists(STATE):
        state = json.load(open(STATE))
    reshard_existing(state)
    if not state.get("backfill_reset_v2"):
        # Before this fix, a failed backfill list call (rate limit)
        # read as an empty page and marked every folder's history
        # drained forever. Restart the siphon from page 1; seen PRs
        # are skipped, so nothing is harvested twice.
        state["backfill_page"] = {}
        state["backfill_reset_v2"] = True
        print("backfill siphon reset to page 1 for all folders")
    cursor = state["cursor"] % len(REPOS)
    added_total = 0
    folders_this_run = len(REPOS) if ALL_FOLDERS else FOLDERS_PER_RUN
    prs_per_folder = 2 if ALL_FOLDERS else PRS_PER_FOLDER
    for i in range(folders_this_run):
        folder = (cursor + i) % len(REPOS) + 1
        repo = REPOS[folder - 1]
        seen = set(state["seen"].get(str(folder), []))
        rows, taken = [], 0
        # All-folders mode alternates sides each run to fit the rate
        # budget; rotation mode does both sides every visit.
        side = state.get("run_parity", 0) % 2 if ALL_FOLDERS else None
        # Fresh: most recently updated closed PRs.
        prs = [] if side == 1 else api(
            f"/repos/{repo}/pulls?state=closed&sort=updated"
            f"&direction=desc&per_page=50") or []
        fresh_cap = prs_per_folder if side == 0 else prs_per_folder // 2
        for pr in prs:
            if taken >= fresh_cap:
                break
            if pr["number"] in seen:
                continue
            row = harvest_pr(repo, pr["number"], listed=pr if ALL_FOLDERS else None)
            if row is None:
                continue
            rows.append(row)
            seen.add(pr["number"])
            taken += 1
            time.sleep(0.1)
        # Backfill siphon: oldest closed PRs first, page cursor per
        # folder, so the full history drains over time.
        backfill = state.setdefault("backfill_page", {})
        page = backfill.get(str(folder), 1)
        if page > 0 and side != 0:
            taken_old = 0
            old_cap = prs_per_folder if side == 1 else prs_per_folder - prs_per_folder // 2
            # Walk forward over fully-seen pages in the same run (up
            # to 10) so recovery and page turns do not waste a run.
            for _ in range(10):
                old_prs = api(f"/repos/{repo}/pulls?state=closed&sort=created"
                              f"&direction=asc&per_page=50&page={page}")
                if old_prs is None:
                    break  # API failure: keep the page, retry next run.
                    # Never read a failure as an empty/drained history.
                if not old_prs:
                    break  # no closed PRs yet; recheck next run
                for pr in old_prs:
                    if taken_old >= old_cap:
                        break
                    if pr["number"] in seen:
                        continue
                    row = harvest_pr(repo, pr["number"],
                                     listed=pr if ALL_FOLDERS else None)
                    if row is None:
                        continue
                    rows.append(row)
                    seen.add(pr["number"])
                    taken += 1
                    taken_old += 1
                    time.sleep(0.1)
                if not all(p["number"] in seen for p in old_prs):
                    break  # unseen rows remain on this page
                if len(old_prs) < 50:
                    backfill[str(folder)] = 0  # history drained
                    page = 0
                    break
                page += 1
                backfill[str(folder)] = page
                if taken_old >= old_cap:
                    break
        if rows:
            folder_dir = os.path.join(ROOT, "data", str(folder))
            os.makedirs(folder_dir, exist_ok=True)
            part = state.setdefault("parts", {}).get(str(folder), 1)
            path = os.path.join(folder_dir, f"part-{part:04d}.jsonl")
            size = os.path.getsize(path) if os.path.exists(path) else 0
            fh = open(path, "a")
            for row in rows:
                line = json.dumps(row) + "\n"
                if size > 0 and size + len(line) > SHARD_CAP:
                    fh.close()
                    part += 1
                    state["parts"][str(folder)] = part
                    path = os.path.join(folder_dir, f"part-{part:04d}.jsonl")
                    size = os.path.getsize(path) if os.path.exists(path) else 0
                    fh = open(path, "a")
                fh.write(line)
                size += len(line)
            fh.close()
        state["seen"][str(folder)] = sorted(seen)
        added_total += taken
        merged = sum(1 for r in rows if r["outcome"] == "merged")
        print(f"folder {folder}: +{taken} rows ({merged} merged)")
    state["cursor"] = (cursor + folders_this_run) % len(REPOS)
    state["run_parity"] = state.get("run_parity", 0) + 1
    state["total_rows"] = state.get("total_rows", 0) + added_total
    with open(STATE, "w") as fh:
        json.dump(state, fh, indent=1)
    print(f"added {added_total} rows; total {state['total_rows']}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
