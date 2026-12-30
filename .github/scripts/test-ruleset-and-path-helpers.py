#!/usr/bin/env python3
"""Unit tests for check-changed-paths.py and check-ruleset-drift.py."""

from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import threading
import unittest
from unittest import mock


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
check_ruleset_drift = _load_module("check_ruleset_drift", "check-ruleset-drift.py")


class PathFilterTests(unittest.TestCase):
    def test_renamed_source_and_non_ascii_paths_trigger_validation(self):
        paths = ["src/old.rs", "docs/new.md", "tests/naïve\ncase.rs"]
        with mock.patch.object(check_paths.subprocess, "run") as run:
            run.return_value.stdout = "\0".join(paths) + "\0"
            changed = check_paths.git_changed_files("origin/main")
            self.assertIn("--no-renames", run.call_args.args[0])
            self.assertIn("-z", run.call_args.args[0])
        self.assertEqual(changed, paths)
        code, matches = check_paths.evaluate_changed_files(
            changed, include=["src/**", "tests/**"]
        )
        self.assertTrue(code)
        self.assertEqual(matches, [paths[0], paths[2]])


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
    def __init__(self, rulesets: dict[int, dict]) -> None:
        self.rulesets = rulesets
        self.requests: list[tuple[str, str]] = []


def _make_readonly_handler(state: _MockGitHubState):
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

        def _reject_write(self, method: str) -> None:
            state.requests.append((method, self.path))
            self._send(405, {"message": f"Write method {method} is forbidden"})

        def do_GET(self) -> None:  # noqa: N802
            state.requests.append(("GET", self.path))
            if self.path.startswith("/repos/owner/repo/rulesets?"):
                summaries = [
                    {
                        "id": rid,
                        "name": rs["name"],
                        "target": rs["target"],
                        "enforcement": rs["enforcement"],
                    }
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
            self._reject_write("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._reject_write("PUT")

        def do_PATCH(self) -> None:  # noqa: N802
            self._reject_write("PATCH")

        def do_DELETE(self) -> None:  # noqa: N802
            self._reject_write("DELETE")

    return Handler


class RulesetDriftCheckTests(unittest.TestCase):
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

    def _run_default_cli(
        self,
        state: _MockGitHubState,
        spec: dict | None = None,
    ) -> tuple[int, str, str]:
        server = HTTPServer(("127.0.0.1", 0), _make_readonly_handler(state))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}"
        stdout = io.StringIO()
        stderr = io.StringIO()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                spec_path = Path(tmpdir) / "main-protection.json"
                spec_path.write_text(
                    json.dumps(spec if spec is not None else self.SAMPLE_SPEC),
                    encoding="utf-8",
                )
                with (
                    contextlib.redirect_stdout(stdout),
                    contextlib.redirect_stderr(stderr),
                ):
                    rc = check_ruleset_drift.main(
                        [
                            "--repo",
                            "owner/repo",
                            "--ruleset-file",
                            str(spec_path),
                            "--api-url",
                            url,
                            "--token",
                            "test-token",
                        ]
                    )
                return rc, stdout.getvalue(), stderr.getvalue()
        finally:
            server.shutdown()
            server.server_close()

    def test_default_invocation_passes_when_in_sync_and_makes_only_get_requests(self):
        live = json.loads(json.dumps(self.SAMPLE_SPEC))
        live["id"] = 42
        live["node_id"] = "RRS_123"
        live["source_type"] = "Repository"
        live["rules"][3]["parameters"]["required_status_checks"] = [
            {"context": "cargo-deny & OSV-Scanner", "integration_id": None},
            {"context": "contracts", "integration_id": None},
        ]
        state = _MockGitHubState(rulesets={42: live})

        rc, stdout, stderr = self._run_default_cli(state)
        self.assertEqual(rc, 0)
        self.assertIn("OK: Ruleset 'Protect main' on owner/repo (id=42)", stdout)
        self.assertEqual(stderr, "")
        self.assertEqual(
            state.requests,
            [
                ("GET", "/repos/owner/repo/rulesets?includes_parents=false"),
                ("GET", "/repos/owner/repo/rulesets/42"),
            ],
        )

    def test_default_invocation_reports_missing_ruleset_without_writing(self):
        state = _MockGitHubState(rulesets={})

        rc, stdout, stderr = self._run_default_cli(state)
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertIn("DRIFT: Ruleset 'Protect main' does not exist on owner/repo.", stderr)
        self.assertEqual(
            state.requests,
            [("GET", "/repos/owner/repo/rulesets?includes_parents=false")],
        )
        self.assertEqual(state.rulesets, {})

    def test_default_invocation_reports_drift_without_writing(self):
        drifted = json.loads(json.dumps(self.SAMPLE_SPEC))
        drifted["id"] = 42
        drifted["rules"][3]["parameters"]["required_status_checks"] = [{"context": "contracts"}]
        before_snapshot = json.loads(json.dumps(drifted))
        state = _MockGitHubState(rulesets={42: drifted})

        rc, stdout, stderr = self._run_default_cli(state)
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertIn("DRIFT: Ruleset 'Protect main' on owner/repo (id=42) differs", stderr)
        self.assertIn("cargo-deny & OSV-Scanner", stderr)
        self.assertEqual(
            state.requests,
            [
                ("GET", "/repos/owner/repo/rulesets?includes_parents=false"),
                ("GET", "/repos/owner/repo/rulesets/42"),
            ],
        )
        self.assertEqual(state.rulesets[42], before_snapshot)

    def test_default_invocation_reports_duplicate_rulesets_without_writing(self):
        first = json.loads(json.dumps(self.SAMPLE_SPEC))
        first["id"] = 41
        second = json.loads(json.dumps(self.SAMPLE_SPEC))
        second["id"] = 42
        state = _MockGitHubState(rulesets={41: first, 42: second})

        rc, stdout, stderr = self._run_default_cli(state)
        self.assertEqual(rc, 1)
        self.assertEqual(stdout, "")
        self.assertIn("Multiple rulesets named 'Protect main'", stderr)
        self.assertEqual(
            state.requests,
            [("GET", "/repos/owner/repo/rulesets?includes_parents=false")],
        )

    def test_cli_is_strictly_readonly_and_ignores_administration_token_env(self):
        for forbidden_attr in (
            "create_ruleset",
            "update_ruleset",
            "delete_legacy_branch_protection",
        ):
            self.assertFalse(hasattr(check_ruleset_drift.GitHubClient, forbidden_attr))

        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"RULESET_SYNC_TOKEN": "should-not-be-used"}, clear=True),
            contextlib.redirect_stderr(stderr),
        ):
            rc = check_ruleset_drift.main(
                [
                    "--repo",
                    "owner/repo",
                    "--ruleset-file",
                    str(RULESETS_DIR / "main-protection.json"),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("GITHUB_TOKEN", stderr.getvalue())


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

        def run_gate(
            changes_result: str,
            code_changed: str,
            contracts_result: str,
        ) -> subprocess.CompletedProcess[str]:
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

    def test_ruleset_drift_audit_is_strictly_readonly_with_no_apply_workflow(self):
        self.assertFalse((WORKFLOWS_DIR / "ruleset-sync.yml").exists())
        self.assertFalse((WORKFLOWS_DIR / "ruleset-apply.yml").exists())
        self.assertFalse((SCRIPTS_DIR / "sync-rulesets.py").exists())

        audit_text = (WORKFLOWS_DIR / "ruleset-drift-audit.yml").read_text(encoding="utf-8")
        self.assertIn("schedule:", audit_text)
        self.assertIn("check-ruleset-drift.py", audit_text)
        self.assertIn("GITHUB_TOKEN", audit_text)
        self.assertNotIn("RULESET_SYNC_TOKEN", audit_text)
        self.assertNotIn("apply", audit_text.lower())

        for workflow_path in sorted(WORKFLOWS_DIR.glob("*.yml")):
            text = workflow_path.read_text(encoding="utf-8")
            self.assertNotIn(
                "RULESET_SYNC_TOKEN",
                text,
                f"Unexpected RULESET_SYNC_TOKEN reference in {workflow_path.name}",
            )

        cli_text = (SCRIPTS_DIR / "check-ruleset-drift.py").read_text(encoding="utf-8")
        self.assertNotIn("RULESET_SYNC_TOKEN", cli_text)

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
