#!/usr/bin/env python3
"""Unit tests for check-changed-paths.py and sync-rulesets.py."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import textwrap
import threading
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parent
GITHUB_DIR = SCRIPTS_DIR.parent
WORKFLOWS_DIR = GITHUB_DIR / "workflows"
RULESETS_DIR = GITHUB_DIR / "rulesets"


def _load_module(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check_paths = _load_module("check_changed_paths", "check-changed-paths.py")
sync_rulesets = _load_module("sync_rulesets", "sync-rulesets.py")


class PathFilterTests(unittest.TestCase):
    def test_ignore_mode_skips_docs_and_markdown_only_prs(self):
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/ARCHITECTURE.md", "docs/diagrams/flow.svg"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_ignore_mode_triggers_on_mixed_code_and_docs_pr(self):
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "src/lib.rs", "docs/guide.md"],
            ignore=["docs/**", "**/*.md"],
        )
        self.assertTrue(changed)
        self.assertEqual(triggers, ["src/lib.rs"])

    def test_include_mode_skips_non_matching_files(self):
        patterns = [
            "src/**",
            "atproto-spaces/**",
            "Cargo.*",
            "rust-toolchain.toml",
            ".github/workflows/mls-contracts.yml",
        ]
        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/notes.md", "LICENSE"],
            include=patterns,
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_include_mode_matches_cargo_glob_and_nested_paths(self):
        patterns = [
            "src/**",
            "atproto-spaces/**",
            "Cargo.*",
            ".github/workflows/mls-contracts.yml",
        ]
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            "src/generated/mod.rs",
            "atproto-spaces/src/lib.rs",
            ".github/workflows/mls-contracts.yml",
        ]:
            with self.subTest(path=path):
                changed, triggers = check_paths.evaluate_changed_files([path], include=patterns)
                self.assertTrue(changed)
                self.assertEqual(triggers, [path])

        changed, _ = check_paths.evaluate_changed_files(["sub/Cargo.toml"], include=patterns)
        self.assertFalse(changed)


class _MockGitHubState:
    def __init__(self, rulesets: dict[int, dict], legacy_protection: bool = False) -> None:
        self.rulesets = rulesets
        self.legacy_protection = legacy_protection
        self.requests: list[tuple[str, str, dict | None]] = []
        self.next_id = 100


def _make_handler(state: _MockGitHubState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send(self, code: int, body: object | None = None) -> None:
            raw = b"" if body is None else json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _read_json(self) -> dict | None:
            length = int(self.headers.get("Content-Length", "0"))
            if not length:
                return None
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            state.requests.append(("GET", self.path, None))
            if self.path.startswith("/repos/owner/repo/rulesets?"):
                summaries = [
                    {"id": rid, "name": rs["name"], "target": rs["target"], "enforcement": rs["enforcement"]}
                    for rid, rs in state.rulesets.items()
                ]
                self._send(200, summaries)
                return
            if self.path.startswith("/repos/owner/repo/rulesets/"):
                rid = int(self.path.rsplit("/", 1)[-1])
                if rid in state.rulesets:
                    self._send(200, state.rulesets[rid])
                else:
                    self._send(404, {"message": "Not Found"})
                return
            self._send(404, {"message": "Unknown route"})

        def do_POST(self) -> None:  # noqa: N802
            payload = self._read_json()
            state.requests.append(("POST", self.path, payload))
            if self.path == "/repos/owner/repo/rulesets" and payload is not None:
                rid = state.next_id
                state.next_id += 1
                stored = {**payload, "id": rid, "source_type": "Repository"}
                state.rulesets[rid] = stored
                self._send(201, stored)
                return
            self._send(404, {"message": "Unknown route"})

        def do_PUT(self) -> None:  # noqa: N802
            payload = self._read_json()
            state.requests.append(("PUT", self.path, payload))
            if self.path.startswith("/repos/owner/repo/rulesets/") and payload is not None:
                rid = int(self.path.rsplit("/", 1)[-1])
                if rid in state.rulesets:
                    stored = {**payload, "id": rid, "source_type": "Repository"}
                    state.rulesets[rid] = stored
                    self._send(200, stored)
                    return
            self._send(404, {"message": "Unknown route"})

        def do_DELETE(self) -> None:  # noqa: N802
            state.requests.append(("DELETE", self.path, None))
            if self.path == "/repos/owner/repo/branches/main/protection":
                if state.legacy_protection:
                    state.legacy_protection = False
                    self._send(204, None)
                else:
                    self._send(404, {"message": "Branch not protected"})
                return
            self._send(404, {"message": "Unknown route"})

    return Handler


class RulesetSyncTests(unittest.TestCase):
    SAMPLE_SPEC = {
        "name": "Protect main",
        "target": "branch",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["refs/heads/main"], "exclude": []}},
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {
                "type": "pull_request",
                "parameters": {
                    "dismiss_stale_reviews_on_push": False,
                    "require_code_owner_review": False,
                    "require_last_push_approval": False,
                    "required_approving_review_count": 0,
                    "required_review_thread_resolution": False,
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": False,
                    "do_not_enforce_on_create": False,
                    "required_status_checks": [
                        {"context": "contracts"},
                        {"context": "cargo-deny & OSV-Scanner"},
                    ],
                },
            },
        ],
        "bypass_actors": [],
    }

    def _with_server(self, state: _MockGitHubState):
        server = HTTPServer(("127.0.0.1", 0), _make_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}"
        return server, sync_rulesets.GitHubClient(token="test-token", api_url=url)

    def test_check_fails_when_missing_then_apply_creates_and_second_apply_is_noop(self):
        state = _MockGitHubState(rulesets={})
        server, client = self._with_server(state)
        try:
            rc = sync_rulesets.sync_ruleset(client, "owner/repo", self.SAMPLE_SPEC, check_only=True)
            self.assertEqual(rc, 1)

            rc = sync_rulesets.sync_ruleset(client, "owner/repo", self.SAMPLE_SPEC, check_only=False)
            self.assertEqual(rc, 0)
            self.assertEqual([m for m, _, _ in state.requests if m in ("POST", "PUT")], ["POST"])

            # GitHub returns extra metadata and null integration_id on GET.
            created = state.rulesets[100]
            created["node_id"] = "RRS_123"
            created["rules"][3]["parameters"]["required_status_checks"] = [
                {"context": "cargo-deny & OSV-Scanner", "integration_id": None},
                {"context": "contracts", "integration_id": None},
            ]

            rc = sync_rulesets.sync_ruleset(client, "owner/repo", self.SAMPLE_SPEC, check_only=True)
            self.assertEqual(rc, 0)

            rc = sync_rulesets.sync_ruleset(client, "owner/repo", self.SAMPLE_SPEC, check_only=False)
            self.assertEqual(rc, 0)
            # Still only the single initial POST; second apply was a no-op.
            self.assertEqual([m for m, _, _ in state.requests if m in ("POST", "PUT")], ["POST"])
        finally:
            server.shutdown()
            server.server_close()

    def test_drift_detected_and_updated_with_put_and_legacy_protection_removed(self):
        drifted = json.loads(json.dumps(self.SAMPLE_SPEC))
        drifted["id"] = 42
        drifted["rules"][3]["parameters"]["required_status_checks"] = [{"context": "contracts"}]
        state = _MockGitHubState(rulesets={42: drifted}, legacy_protection=True)
        server, client = self._with_server(state)
        try:
            rc = sync_rulesets.sync_ruleset(client, "owner/repo", self.SAMPLE_SPEC, check_only=True)
            self.assertEqual(rc, 1)

            rc = sync_rulesets.sync_ruleset(
                client,
                "owner/repo",
                self.SAMPLE_SPEC,
                check_only=False,
                remove_legacy_branch_protection=True,
            )
            self.assertEqual(rc, 0)
            self.assertFalse(state.legacy_protection)
            methods = [m for m, _, _ in state.requests]
            self.assertIn("PUT", methods)
            self.assertIn("DELETE", methods)

            # Second removal handles 404 cleanly.
            rc = sync_rulesets.sync_ruleset(
                client,
                "owner/repo",
                self.SAMPLE_SPEC,
                check_only=False,
                remove_legacy_branch_protection=True,
            )
            self.assertEqual(rc, 0)
        finally:
            server.shutdown()
            server.server_close()


def _extract_contracts_aggregate_script(workflow_text: str) -> str:
    match = re.search(
        r"(?ms)^  contracts:\n.*?^        run: \|\n((?:          .*\n| *\n)+)",
        workflow_text,
    )
    assert match is not None, "Could not locate contracts aggregate job run script"
    return textwrap.dedent(match.group(1))


def _extract_contract_include_patterns(workflow_text: str) -> list[str]:
    return re.findall(r"--include '([^']+)'", workflow_text)


class WorkflowInvariantsTests(unittest.TestCase):
    def test_contract_change_detector_includes_pins_scripts_and_regenerate(self):
        workflow_text = (WORKFLOWS_DIR / "mls-contracts.yml").read_text(encoding="utf-8")
        patterns = _extract_contract_include_patterns(workflow_text)
        self.assertIn(".github/sibling-pins.json", patterns)
        self.assertIn(".github/scripts/**", patterns)
        self.assertIn("Scripts/regenerate.py", patterns)

        for path in [
            ".github/sibling-pins.json",
            ".github/scripts/check-sibling-pins.py",
            ".github/scripts/checkout-siblings.sh",
            "Scripts/regenerate.py",
        ]:
            with self.subTest(path=path):
                changed, triggers = check_paths.evaluate_changed_files([path], include=patterns)
                self.assertTrue(changed)
                self.assertEqual(triggers, [path])

        changed, triggers = check_paths.evaluate_changed_files(
            ["README.md", "docs/notes.md"],
            include=patterns,
        )
        self.assertFalse(changed)
        self.assertEqual(triggers, [])

    def test_contracts_aggregate_job_rejects_empty_and_malformed_code_outputs(self):
        workflow_text = (WORKFLOWS_DIR / "mls-contracts.yml").read_text(encoding="utf-8")
        script = _extract_contracts_aggregate_script(workflow_text)

        def run_gate(changes_result: str, code_changed: str, contracts_result: str) -> subprocess.CompletedProcess[str]:
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "CHANGES_RESULT": changes_result,
                "CODE_CHANGED": code_changed,
                "CONTRACTS_RESULT": contracts_result,
            }
            return subprocess.run(
                ["bash", "-c", script],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

        # Valid pass cases
        self.assertEqual(run_gate("success", "true", "success").returncode, 0)
        self.assertEqual(run_gate("success", "false", "skipped").returncode, 0)
        self.assertEqual(run_gate("success", "false", "success").returncode, 0)

        # Valid failure cases
        self.assertNotEqual(run_gate("success", "true", "failure").returncode, 0)
        self.assertNotEqual(run_gate("success", "true", "skipped").returncode, 0)
        self.assertNotEqual(run_gate("success", "true", "cancelled").returncode, 0)
        self.assertNotEqual(run_gate("success", "false", "failure").returncode, 0)
        self.assertNotEqual(run_gate("failure", "false", "skipped").returncode, 0)

        # Empty and malformed code outputs must fail even when contracts-run was skipped
        for bad_code in ["", " ", "TRUE", "FALSE", "yes", "no", "1", "0", "false ", "true\n"]:
            with self.subTest(bad_code=bad_code):
                proc = run_gate("success", bad_code, "skipped")
                self.assertNotEqual(proc.returncode, 0, f"Expected failure for code={bad_code!r}")
                self.assertIn("Invalid or empty code output", proc.stderr)

    def test_scheduled_drift_audit_is_readonly_and_separated_from_apply(self):
        self.assertFalse((WORKFLOWS_DIR / "ruleset-sync.yml").exists())

        audit_text = (WORKFLOWS_DIR / "ruleset-drift-audit.yml").read_text(encoding="utf-8")
        self.assertIn("schedule:", audit_text)
        self.assertIn("--check", audit_text)
        self.assertNotIn("RULESET_SYNC_TOKEN", audit_text)
        self.assertNotIn("apply", audit_text.lower())

        apply_text = (WORKFLOWS_DIR / "ruleset-apply.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_dispatch:", apply_text)
        self.assertNotIn("schedule:", apply_text)
        self.assertNotIn("pull_request:", apply_text)
        self.assertNotIn("push:", apply_text)
        self.assertIn("RULESET_SYNC_TOKEN", apply_text)

    def test_required_security_audit_remains_unconditional(self):
        ruleset = json.loads((RULESETS_DIR / "main-protection.json").read_text(encoding="utf-8"))
        required_contexts = [
            check["context"]
            for rule in ruleset["rules"]
            if rule["type"] == "required_status_checks"
            for check in rule["parameters"]["required_status_checks"]
        ]
        self.assertIn("cargo-deny & OSV-Scanner", required_contexts)

        audit_text = (WORKFLOWS_DIR / "security-audit.yml").read_text(encoding="utf-8")
        self.assertIn("name: cargo-deny & OSV-Scanner", audit_text)
        # No path filters on pull_request and no conditional `if:` gating the audit job
        self.assertNotRegex(audit_text, r"(?m)^\s+paths(?:-ignore)?:")
        self.assertNotRegex(audit_text, r"(?m)^    if:")


if __name__ == "__main__":
    unittest.main()
