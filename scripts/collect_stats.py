#!/usr/bin/env python3
"""Collect crates.io download stats and GitHub traffic/repo metrics.

Merges new readings into deduplicated CSV files and renders a Markdown dashboard
(`README.md`) in `--out` so an orphan `stats` branch displays live trends on GitHub
without ever losing GitHub's 14-day traffic window or crates.io's 90-day daily window.

Usage:
    python3 scripts/collect_stats.py --out /path/to/stats-dir

Authentication:
    - Uses `TRAFFIC_TOKEN` or `GITHUB_TOKEN` env var if set; otherwise falls back
      to `gh auth token` when run locally.
    - GitHub `/traffic/*` endpoints require a token with push/admin access (classic
      `repo` scope or fine-grained `Administration: Read`). If the token lacks that
      scope, traffic endpoints are skipped gracefully and crates.io + repo stats
      still update.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = "Brainwires/rust-supabase-client"
USER_AGENT = "rust-supabase-client-stats/1.0 (+https://github.com/Brainwires/rust-supabase-client)"
CRATES = [
    "supabase-client-sdk",
    "supabase-client-core",
    "supabase-client-query",
    "supabase-client-derive",
    "supabase-client-auth",
    "supabase-client-realtime",
    "supabase-client-storage",
    "supabase-client-functions",
    "supabase-client-graphql",
    "supabase-client-wasm",
]
INTERNAL_CRATES = set(CRATES)


def http_get_json(url: str, token: str | None = None) -> dict | list:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
        if "api.github.com" in url:
            headers["X-GitHub-Api-Version"] = "2022-11-28"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def resolve_github_token() -> str | None:
    for var in ("TRAFFIC_TOKEN", "GITHUB_TOKEN"):
        val = os.environ.get(var, "").strip()
        if val:
            return val
    try:
        out = subprocess.check_output(
            ["gh", "auth", "token"], stderr=subprocess.DEVNULL, text=True
        ).strip()
        return out or None
    except (FileNotFoundError, subprocess.CalledProcessError):
        return None


def load_csv_map(path: Path, key_cols: tuple[str, ...]) -> dict[tuple[str, ...], dict[str, str]]:
    rows: dict[tuple[str, ...], dict[str, str]] = {}
    if not path.exists():
        return rows
    with path.open("r", newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            key = tuple(row[k] for k in key_cols)
            rows[key] = row
    return rows


def save_csv_map(
    path: Path,
    fieldnames: list[str],
    rows: dict[tuple[str, ...], dict[str, str]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for key in sorted(rows.keys()):
            writer.writerow(rows[key])


def fetch_crates_stats() -> tuple[list[dict], list[dict], list[dict]]:
    crate_summaries = []
    sdk_version_downloads = []
    external_revdeps = []

    for crate in CRATES:
        # Respect crates.io crawler policy (<= 1 req/sec).
        time.sleep(0.35)
        data = http_get_json(f"https://crates.io/api/v1/crates/{crate}")
        c = data["crate"]
        crate_summaries.append(
            {
                "crate": crate,
                "max_version": c.get("max_version", ""),
                "downloads": int(c.get("downloads", 0)),
                "recent_downloads": int(c.get("recent_downloads") or 0),
            }
        )

        if crate == "supabase-client-sdk":
            version_by_id = {v["id"]: v["num"] for v in data.get("versions", [])}
            time.sleep(0.35)
            dl_data = http_get_json(f"https://crates.io/api/v1/crates/{crate}/downloads")
            for entry in dl_data.get("version_downloads", []):
                ver_num = version_by_id.get(entry.get("version"), str(entry.get("version", "")))
                sdk_version_downloads.append(
                    {
                        "date": entry["date"],
                        "version": ver_num,
                        "downloads": int(entry.get("downloads", 0)),
                    }
                )
            for entry in dl_data.get("meta", {}).get("extra_downloads", []):
                sdk_version_downloads.append(
                    {
                        "date": entry["date"],
                        "version": "older",
                        "downloads": int(entry.get("downloads", 0)),
                    }
                )

            time.sleep(0.35)
            rev = http_get_json(f"https://crates.io/api/v1/crates/{crate}/reverse_dependencies")
            for dep in rev.get("versions", []):
                name = dep.get("crate", "")
                if name and name not in INTERNAL_CRATES:
                    external_revdeps.append(
                        {
                            "crate": name,
                            "version": dep.get("num", ""),
                            "downloads": int(dep.get("downloads", 0)),
                        }
                    )

    return crate_summaries, sdk_version_downloads, external_revdeps


def fetch_github_stats(token: str | None) -> tuple[dict | None, dict | None, dict | None, list | None, str | None]:
    try:
        repo = http_get_json(f"https://api.github.com/repos/{REPO}", token)
    except urllib.error.URLError as e:
        return None, None, None, None, f"Failed to fetch GitHub repo metadata: {e}"

    repo_stats = {
        "stars": int(repo.get("stargazers_count", 0)),
        "forks": int(repo.get("forks_count", 0)),
        "watchers": int(repo.get("subscribers_count", 0)),
        "open_issues": int(repo.get("open_issues_count", 0)),
    }

    if not token:
        return repo_stats, None, None, None, "No GitHub token set; skipped /traffic/* endpoints."

    try:
        views = http_get_json(f"https://api.github.com/repos/{REPO}/traffic/views", token)
        clones = http_get_json(f"https://api.github.com/repos/{REPO}/traffic/clones", token)
        referrers = http_get_json(
            f"https://api.github.com/repos/{REPO}/traffic/popular/referrers", token
        )
        return repo_stats, views, clones, referrers, None
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return (
                repo_stats,
                None,
                None,
                None,
                "Token lacks push/admin permission for /traffic/* (set TRAFFIC_TOKEN secret to enable).",
            )
        return repo_stats, None, None, None, f"GitHub traffic API HTTP {e.code}"
    except urllib.error.URLError as e:
        return repo_stats, None, None, None, f"GitHub traffic API error: {e}"


def render_dashboard(
    today: str,
    crate_summaries: list[dict],
    external_revdeps: list[dict],
    repo_stats: dict | None,
    views_map: dict[tuple[str, ...], dict[str, str]],
    clones_map: dict[tuple[str, ...], dict[str, str]],
    referrers: list | None,
    sdk_ver_map: dict[tuple[str, ...], dict[str, str]],
    traffic_note: str | None,
) -> str:
    lines = [
        "# Adoption & Traffic Stats — `rust-supabase-client`",
        "",
        f"Last updated: **{today}** (UTC) · Automated archive preserving GitHub's 14-day traffic window and crates.io's 90-day per-version daily download window.",
        "",
    ]

    if repo_stats:
        lines += [
            "## GitHub Repository",
            "",
            "| Stars | Forks | Watchers | Open Issues |",
            "|------:|------:|---------:|------------:|",
            f"| {repo_stats['stars']} | {repo_stats['forks']} | {repo_stats['watchers']} | {repo_stats['open_issues']} |",
            "",
        ]

    lines += [
        "## crates.io Downloads",
        "",
        "| Crate | Latest | Total Downloads | Recent (90d) |",
        "|-------|--------|----------------:|-------------:|",
    ]
    for c in crate_summaries:
        lines.append(
            f"| `{c['crate']}` | `{c['max_version']}` | {c['downloads']:,} | {c['recent_downloads']:,} |"
        )
    lines.append("")

    # Recent 14-day daily totals for supabase-client-sdk
    daily_sdk: dict[str, int] = {}
    for (date, _ver), row in sdk_ver_map.items():
        daily_sdk[date] = daily_sdk.get(date, 0) + int(row["downloads"])
    recent_sdk_dates = sorted(daily_sdk.keys())[-14:]
    if recent_sdk_dates:
        lines += [
            "### `supabase-client-sdk` Daily Downloads (last 14 days)",
            "",
            "| Date | Downloads |",
            "|------|----------:|",
        ]
        for d in reversed(recent_sdk_dates):
            lines.append(f"| {d} | {daily_sdk[d]:,} |")
        lines.append("")

    lines += ["## External crates.io Reverse Dependencies (`supabase-client-sdk`)", ""]
    if external_revdeps:
        lines += ["| Crate | Version | Downloads |", "|-------|---------|----------:|"]
        for dep in external_revdeps:
            lines.append(f"| `{dep['crate']}` | `{dep['version']}` | {dep['downloads']:,} |")
    else:
        lines.append("_None yet._")
    lines.append("")

    lines += ["## GitHub Traffic (Archived History)", ""]
    if traffic_note:
        lines += [f"> **Note:** {traffic_note}", ""]

    if views_map:
        all_dates = sorted(set(k[0] for k in views_map) | set(k[0] for k in clones_map))
        last_14 = all_dates[-14:]
        total_views = sum(int(r["views"]) for r in views_map.values())
        total_clones = sum(int(r["clones"]) for r in clones_map.values())
        lines += [
            f"Archived days: **{len(all_dates)}** · Cumulative archived views: **{total_views:,}** · Cumulative archived clones: **{total_clones:,}**",
            "",
            "| Date | Views | Unique Visitors | Clones | Unique Cloners |",
            "|------|------:|----------------:|-------:|---------------:|",
        ]
        for d in reversed(last_14):
            v = views_map.get((d,), {"views": "0", "uniques": "0"})
            cl = clones_map.get((d,), {"clones": "0", "uniques": "0"})
            lines.append(
                f"| {d} | {int(v['views']):,} | {int(v['uniques']):,} | {int(cl['clones']):,} | {int(cl['uniques']):,} |"
            )
        lines.append("")

    if referrers:
        lines += [
            "### Top Referrers (Last 14 Days)",
            "",
            "| Referrer | Views | Unique Visitors |",
            "|----------|------:|----------------:|",
        ]
        for ref in referrers:
            lines.append(
                f"| `{ref['referrer']}` | {int(ref['count']):,} | {int(ref['uniques']):,} |"
            )
        lines.append("")

    lines += [
        "## Data Files",
        "",
        "- [`crates_daily.csv`](crates_daily.csv) — daily snapshot of all 10 crates' total and 90-day downloads",
        "- [`sdk_version_downloads.csv`](sdk_version_downloads.csv) — daily per-version downloads for `supabase-client-sdk`",
        "- [`github_repo.csv`](github_repo.csv) — daily stars, forks, watchers, and open issues",
        "- [`github_views.csv`](github_views.csv) — archived daily GitHub views and unique visitors",
        "- [`github_clones.csv`](github_clones.csv) — archived daily GitHub clones and unique cloners",
        "- [`github_referrers.csv`](github_referrers.csv) — periodic snapshots of top GitHub referrers",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Collect crates.io and GitHub stats.")
    parser.add_argument("--out", type=Path, required=True, help="Directory to write CSVs and README.md")
    args = parser.parse_args()

    out_dir: Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    token = resolve_github_token()
    crate_summaries, sdk_ver_dls, external_revdeps = fetch_crates_stats()
    repo_stats, views, clones, referrers, traffic_note = fetch_github_stats(token)

    # 1. crates_daily.csv
    crates_path = out_dir / "crates_daily.csv"
    crates_map = load_csv_map(crates_path, ("date", "crate"))
    for c in crate_summaries:
        crates_map[(today, c["crate"])] = {
            "date": today,
            "crate": c["crate"],
            "max_version": c["max_version"],
            "downloads": str(c["downloads"]),
            "recent_downloads": str(c["recent_downloads"]),
        }
    save_csv_map(
        crates_path,
        ["date", "crate", "max_version", "downloads", "recent_downloads"],
        crates_map,
    )

    # 2. sdk_version_downloads.csv
    sdk_ver_path = out_dir / "sdk_version_downloads.csv"
    sdk_ver_map = load_csv_map(sdk_ver_path, ("date", "version"))
    for entry in sdk_ver_dls:
        sdk_ver_map[(entry["date"], entry["version"])] = {
            "date": entry["date"],
            "version": entry["version"],
            "downloads": str(entry["downloads"]),
        }
    save_csv_map(sdk_ver_path, ["date", "version", "downloads"], sdk_ver_map)

    # 3. github_repo.csv
    repo_path = out_dir / "github_repo.csv"
    repo_map = load_csv_map(repo_path, ("date",))
    if repo_stats:
        repo_map[(today,)] = {
            "date": today,
            "stars": str(repo_stats["stars"]),
            "forks": str(repo_stats["forks"]),
            "watchers": str(repo_stats["watchers"]),
            "open_issues": str(repo_stats["open_issues"]),
        }
        save_csv_map(repo_path, ["date", "stars", "forks", "watchers", "open_issues"], repo_map)

    # 4. github_views.csv
    views_path = out_dir / "github_views.csv"
    views_map = load_csv_map(views_path, ("date",))
    if views:
        for entry in views.get("views", []):
            d = entry["timestamp"][:10]
            views_map[(d,)] = {
                "date": d,
                "views": str(entry["count"]),
                "uniques": str(entry["uniques"]),
            }
        save_csv_map(views_path, ["date", "views", "uniques"], views_map)

    # 5. github_clones.csv
    clones_path = out_dir / "github_clones.csv"
    clones_map = load_csv_map(clones_path, ("date",))
    if clones:
        for entry in clones.get("clones", []):
            d = entry["timestamp"][:10]
            clones_map[(d,)] = {
                "date": d,
                "clones": str(entry["count"]),
                "uniques": str(entry["uniques"]),
            }
        save_csv_map(clones_path, ["date", "clones", "uniques"], clones_map)

    # 6. github_referrers.csv
    ref_path = out_dir / "github_referrers.csv"
    ref_map = load_csv_map(ref_path, ("date", "referrer"))
    if referrers:
        for entry in referrers:
            ref_map[(today, entry["referrer"])] = {
                "date": today,
                "referrer": entry["referrer"],
                "views": str(entry["count"]),
                "uniques": str(entry["uniques"]),
            }
        save_csv_map(ref_path, ["date", "referrer", "views", "uniques"], ref_map)

    # 7. README.md dashboard
    dashboard = render_dashboard(
        today=today,
        crate_summaries=crate_summaries,
        external_revdeps=external_revdeps,
        repo_stats=repo_stats,
        views_map=views_map,
        clones_map=clones_map,
        referrers=referrers,
        sdk_ver_map=sdk_ver_map,
        traffic_note=traffic_note,
    )
    (out_dir / "README.md").write_text(dashboard, encoding="utf-8")

    if traffic_note:
        print(f"Note: {traffic_note}", file=sys.stderr)
    print(f"Updated stats in {out_dir} for {today}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
