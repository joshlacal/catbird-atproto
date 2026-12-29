#!/usr/bin/env python3
"""Read-only GitHub Rulesets drift-detection CLI.

Reads a committed repository ruleset JSON file (default:
`.github/rulesets/main-protection.json`) and compares it against the live
ruleset on GitHub using read-only `GET` requests against the Repository
Rulesets REST API:

  - Exits 0 if the live ruleset matches the committed JSON specification.
  - Exits 1 with a unified diff (or missing-ruleset message) if the live
    ruleset is missing or differs from the committed JSON specification.

This script never creates, modifies, or deletes repository rulesets or branch
protection settings.

Authentication:
  Reads a bearer token from `--token` or `GITHUB_TOKEN`.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
from pathlib import Path
import sys
from typing import Any
import urllib.error
import urllib.request


API_VERSION = "2022-11-28"
DEFAULT_API_URL = "https://api.github.com"
DEFAULT_RULESET_FILE = Path(".github/rulesets/main-protection.json")
USER_AGENT = "catbird-ruleset-drift-check/1.0"


class GitHubApiError(RuntimeError):
    def __init__(self, method: str, url: str, status: int, body: str) -> None:
        super().__init__(f"{method} {url} failed with HTTP {status}: {body}")
        self.method = method
        self.url = url
        self.status = status
        self.body = body


class GitHubClient:
    """Strictly read-only GitHub REST API client (GET requests only)."""

    def __init__(self, token: str, api_url: str = DEFAULT_API_URL) -> None:
        self.token = token
        self.api_url = api_url.rstrip("/")

    def get_json(self, path: str) -> Any:
        url = f"{self.api_url}{path}"
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": USER_AGENT,
        }
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else None
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            raise GitHubApiError("GET", url, exc.code, raw) from exc

    def list_rulesets(self, repo: str) -> list[dict[str, Any]]:
        data = self.get_json(f"/repos/{repo}/rulesets?includes_parents=false")
        if not isinstance(data, list):
            raise RuntimeError(f"Expected list from rulesets endpoint, got {type(data).__name__}")
        return data

    def get_ruleset(self, repo: str, ruleset_id: int) -> dict[str, Any]:
        data = self.get_json(f"/repos/{repo}/rulesets/{ruleset_id}")
        if not isinstance(data, dict):
            raise RuntimeError(f"Expected object from ruleset endpoint, got {type(data).__name__}")
        return data


def _normalize_status_check(entry: dict[str, Any]) -> dict[str, Any]:
    normalized = {"context": entry["context"]}
    if entry.get("integration_id") is not None:
        normalized["integration_id"] = entry["integration_id"]
    return normalized


def _normalize_rule(
    rule: dict[str, Any],
    desired_param_keys_by_type: dict[str, set[str]],
) -> dict[str, Any]:
    rule_type = rule["type"]
    out: dict[str, Any] = {"type": rule_type}
    params = rule.get("parameters")
    if isinstance(params, dict):
        desired_keys = desired_param_keys_by_type.get(rule_type)
        filtered_params: dict[str, Any] = {}
        keys = sorted(desired_keys) if desired_keys is not None else sorted(params.keys())
        for key in keys:
            if key not in params:
                continue
            val = params[key]
            if key == "required_status_checks" and isinstance(val, list):
                normalized_checks = [_normalize_status_check(item) for item in val]
                normalized_checks.sort(
                    key=lambda item: (item["context"], item.get("integration_id") or -1)
                )
                filtered_params[key] = normalized_checks
            else:
                filtered_params[key] = val
        if filtered_params:
            out["parameters"] = filtered_params
    return out


def normalize_ruleset(
    ruleset: dict[str, Any],
    *,
    reference_spec: dict[str, Any],
) -> dict[str, Any]:
    """Extract and canonicalize managed ruleset fields for drift comparison."""
    desired_param_keys_by_type: dict[str, set[str]] = {}
    for rule in reference_spec.get("rules", []):
        if isinstance(rule.get("parameters"), dict):
            desired_param_keys_by_type[rule["type"]] = set(rule["parameters"].keys())

    ref_name = (ruleset.get("conditions") or {}).get("ref_name") or {}
    conditions = {
        "ref_name": {
            "include": sorted(ref_name.get("include") or []),
            "exclude": sorted(ref_name.get("exclude") or []),
        }
    }

    rules = [
        _normalize_rule(rule, desired_param_keys_by_type)
        for rule in (ruleset.get("rules") or [])
    ]
    rules.sort(key=lambda r: r["type"])

    bypass_actors = sorted(
        (
            {
                "actor_id": actor.get("actor_id"),
                "actor_type": actor.get("actor_type"),
                "bypass_mode": actor.get("bypass_mode"),
            }
            for actor in (ruleset.get("bypass_actors") or [])
        ),
        key=lambda a: (
            str(a.get("actor_type") or ""),
            str(a.get("actor_id") or ""),
            str(a.get("bypass_mode") or ""),
        ),
    )

    return {
        "name": ruleset.get("name"),
        "target": ruleset.get("target"),
        "enforcement": ruleset.get("enforcement"),
        "conditions": conditions,
        "rules": rules,
        "bypass_actors": bypass_actors,
    }


def format_diff(desired: dict[str, Any], live: dict[str, Any]) -> str:
    desired_text = json.dumps(desired, indent=2, sort_keys=True) + "\n"
    live_text = json.dumps(live, indent=2, sort_keys=True) + "\n"
    return "".join(
        difflib.unified_diff(
            live_text.splitlines(keepends=True),
            desired_text.splitlines(keepends=True),
            fromfile="live (GitHub)",
            tofile="desired (.github/rulesets/main-protection.json)",
        )
    )


def find_ruleset_by_name(rulesets: list[dict[str, Any]], name: str) -> dict[str, Any] | None:
    matches = [rs for rs in rulesets if rs.get("name") == name]
    if len(matches) > 1:
        ids = [rs.get("id") for rs in matches]
        raise RuntimeError(f"Multiple rulesets named {name!r} found on GitHub (ids={ids})")
    return matches[0] if matches else None


def check_ruleset_drift(
    client: GitHubClient,
    repo: str,
    spec: dict[str, Any],
) -> int:
    name = spec["name"]
    existing_summary = find_ruleset_by_name(client.list_rulesets(repo), name)
    desired_norm = normalize_ruleset(spec, reference_spec=spec)

    if existing_summary is None:
        print(f"DRIFT: Ruleset {name!r} does not exist on {repo}.", file=sys.stderr)
        return 1

    ruleset_id = int(existing_summary["id"])
    live_full = client.get_ruleset(repo, ruleset_id)
    live_norm = normalize_ruleset(live_full, reference_spec=spec)
    diff = format_diff(desired_norm, live_norm)
    if not diff:
        print(f"OK: Ruleset {name!r} on {repo} (id={ruleset_id}) matches committed specification.")
        return 0

    print(
        f"DRIFT: Ruleset {name!r} on {repo} (id={ruleset_id}) differs from committed specification:",
        file=sys.stderr,
    )
    print(diff, file=sys.stderr, end="")
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY", ""),
        help="GitHub repository in owner/name format (default: $GITHUB_REPOSITORY).",
    )
    parser.add_argument(
        "--ruleset-file",
        type=Path,
        default=DEFAULT_RULESET_FILE,
        help=f"Path to ruleset JSON specification (default: {DEFAULT_RULESET_FILE}).",
    )
    parser.add_argument(
        "--api-url",
        default=os.environ.get("GITHUB_API_URL", DEFAULT_API_URL),
        help=f"GitHub REST API base URL (default: {DEFAULT_API_URL}).",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="GitHub bearer token (defaults to $GITHUB_TOKEN).",
    )
    args = parser.parse_args(argv)

    if not args.repo or "/" not in args.repo:
        print(
            "Error: --repo must be specified in 'owner/name' format (or set GITHUB_REPOSITORY).",
            file=sys.stderr,
        )
        return 2

    token = args.token or os.environ.get("GITHUB_TOKEN")
    if not token:
        print(
            "Error: Missing GitHub token. Set GITHUB_TOKEN or pass --token.",
            file=sys.stderr,
        )
        return 2

    if not args.ruleset_file.is_file():
        print(f"Error: Ruleset file not found: {args.ruleset_file}", file=sys.stderr)
        return 2

    spec = json.loads(args.ruleset_file.read_text(encoding="utf-8"))
    client = GitHubClient(token=token, api_url=args.api_url)
    try:
        return check_ruleset_drift(client, args.repo, spec)
    except (GitHubApiError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
