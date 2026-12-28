#!/usr/bin/env python3
"""Tests for .github/scripts/checkout-siblings.sh and clone-sibling-heads.sh.

Verifies that both helpers:
  1. Fail before modifying any destination when a target path already exists
     (default parent directory, explicit --dest, --all, valid symlink, or
     dangling symlink) and leave sentinel files completely untouched.
  2. Succeed cleanly when pointed at an empty isolated --dest directory
     (including checkout-siblings.sh --all).
  3. Remain Bash 3.2 compatible (no Bash 4+ mapfile/readarray builtins) and
     fail closed with visible stderr errors on malformed manifests without
     accepting partial output.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKOUT_HELPER = REPO_ROOT / ".github" / "scripts" / "checkout-siblings.sh"
CLONE_HEADS_HELPER = REPO_ROOT / ".github" / "scripts" / "clone-sibling-heads.sh"


def run_git(cwd: Path, *args: str) -> str:
    env = os.environ.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Test Author",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test Author",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def create_bare_sibling(
    bare_root: Path, name: str, extra_commit: bool = False
) -> tuple[str, str]:
    """Create a bare repo `<bare_root>/<name>.git` on branch `main`.

    Returns `(pinned_sha, head_sha)`.
    """
    work = bare_root / f"_work_{name}"
    work.mkdir(parents=True)
    run_git(work, "init", "-q", "-b", "main")
    (work / "README.md").write_text(f"# {name}\n", encoding="utf-8")
    run_git(work, "add", "README.md")
    run_git(work, "commit", "-q", "-m", "initial commit")
    pinned_sha = run_git(work, "rev-parse", "HEAD")

    head_sha = pinned_sha
    if extra_commit:
        (work / "UPDATE.md").write_text("second commit\n", encoding="utf-8")
        run_git(work, "add", "UPDATE.md")
        run_git(work, "commit", "-q", "-m", "second commit")
        head_sha = run_git(work, "rev-parse", "HEAD")

    bare = bare_root / f"{name}.git"
    run_git(bare_root, "clone", "-q", "--bare", str(work), str(bare))
    shutil.rmtree(work)
    return pinned_sha, head_sha


def setup_fake_repo(workspace: Path, pins: dict[str, str]) -> Path:
    """Create `<workspace>/catbird-atproto` with `.github/sibling-pins.json` and both helpers."""
    fake_repo = workspace / "catbird-atproto"
    scripts_dir = fake_repo / ".github" / "scripts"
    scripts_dir.mkdir(parents=True)
    (fake_repo / ".github" / "sibling-pins.json").write_text(
        json.dumps(pins, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    for helper in (CHECKOUT_HELPER, CLONE_HEADS_HELPER):
        dst = scripts_dir / helper.name
        shutil.copy2(helper, dst)
        dst.chmod(0o755)
    return fake_repo


class SiblingHelpersSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="catbird-atproto-sibling-test-")
        self.tmp_path = Path(self._tmp.name)
        self.bare_root = self.tmp_path / "remotes"
        self.bare_root.mkdir()
        self.petrel_pin, self.petrel_head = create_bare_sibling(
            self.bare_root, "Petrel", extra_commit=False
        )
        self.labyrinth_pin, self.labyrinth_head = create_bare_sibling(
            self.bare_root, "labyrinth", extra_commit=True
        )
        self.pins = {
            "Petrel": self.petrel_pin,
            "labyrinth": self.labyrinth_pin,
        }
        self.bash32_env_file = self.tmp_path / "bash32_compat.sh"
        self.bash32_env_file.write_text(
            "shopt -s compat32 2>/dev/null || true\n"
            "enable -n mapfile readarray 2>/dev/null || true\n",
            encoding="utf-8",
        )
        self.base_env = os.environ.copy()
        self.base_env["SIBLING_GIT_BASE_URL"] = f"file://{self.bare_root}"
        self.base_env["BASH_ENV"] = str(self.bash32_env_file)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_checkout_siblings_refuses_existing_default_parent_and_preserves_sentinel(
        self,
    ) -> None:
        ws = self.tmp_path / "local-dev-checkout"
        fake_repo = setup_fake_repo(ws, self.pins)

        existing_sibling = ws / "Petrel"
        existing_sibling.mkdir(parents=True)
        sentinel = existing_sibling / "SENTINEL_UNCOMMITTED.txt"
        sentinel_content = "keep-this-local-sibling-work-intact\n"
        sentinel.write_text(sentinel_content, encoding="utf-8")

        # Request labyrinth first and Petrel second to prove preflight fails
        # before creating or modifying ANY destination.
        proc = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "labyrinth", "Petrel"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0, "expected refusal when sibling already exists")
        self.assertIn("already exists", proc.stderr)
        self.assertTrue(sentinel.is_file(), "sentinel file must survive untouched")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_content)
        self.assertFalse(
            (ws / "labyrinth").exists(),
            "must fail before creating or modifying other sibling destinations",
        )

    def test_checkout_siblings_refuses_existing_explicit_dest_and_preserves_sentinel(
        self,
    ) -> None:
        ws = self.tmp_path / "explicit-dest-checkout"
        fake_repo = setup_fake_repo(ws, self.pins)
        custom_dest = self.tmp_path / "custom-dest"
        existing_sibling = custom_dest / "Petrel"
        existing_sibling.mkdir(parents=True)
        sentinel = existing_sibling / "SENTINEL.txt"
        sentinel.write_text("do-not-delete\n", encoding="utf-8")

        proc = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "--dest", str(custom_dest), "Petrel"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already exists", proc.stderr)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "do-not-delete\n")

    def test_checkout_siblings_refuses_valid_and_dangling_symlinks(self) -> None:
        ws = self.tmp_path / "symlink-checkout"
        fake_repo = setup_fake_repo(ws, self.pins)

        # Valid symlink pointing to a directory containing a sentinel file.
        real_dir = self.tmp_path / "real-petrel"
        real_dir.mkdir()
        sentinel = real_dir / "SENTINEL.txt"
        sentinel.write_text("symlink-target-sentinel\n", encoding="utf-8")
        valid_dest = self.tmp_path / "valid-symlink-dest"
        valid_dest.mkdir()
        valid_link = valid_dest / "Petrel"
        valid_link.symlink_to(real_dir)

        proc = subprocess.run(
            [
                "./.github/scripts/checkout-siblings.sh",
                "--dest",
                str(valid_dest),
                "labyrinth",
                "Petrel",
            ],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already exists", proc.stderr)
        self.assertTrue(valid_link.is_symlink(), "valid symlink must remain untouched")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "symlink-target-sentinel\n")
        self.assertFalse((valid_dest / "labyrinth").exists())

        # Dangling symlink.
        dangling_dest = self.tmp_path / "dangling-symlink-dest"
        dangling_dest.mkdir()
        dangling_link = dangling_dest / "Petrel"
        dangling_link.symlink_to(self.tmp_path / "does-not-exist")

        proc2 = subprocess.run(
            [
                "./.github/scripts/checkout-siblings.sh",
                "--dest",
                str(dangling_dest),
                "labyrinth",
                "Petrel",
            ],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc2.returncode, 0)
        self.assertIn("already exists", proc2.stderr)
        self.assertTrue(dangling_link.is_symlink(), "dangling symlink must remain untouched")
        self.assertFalse((dangling_dest / "labyrinth").exists())

    def test_clone_sibling_heads_refuses_existing_default_parent_and_preserves_sentinel(
        self,
    ) -> None:
        ws = self.tmp_path / "local-dev-heads"
        fake_repo = setup_fake_repo(ws, self.pins)

        # Pre-populate labyrinth (sorted second after Petrel) to prove preflight
        # fails before Petrel is cloned or summary is written.
        existing_sibling = ws / "labyrinth"
        existing_sibling.mkdir(parents=True)
        sentinel = existing_sibling / "SENTINEL_UNCOMMITTED.txt"
        sentinel_content = "keep-this-local-sibling-work-intact\n"
        sentinel.write_text(sentinel_content, encoding="utf-8")

        summary_file = self.tmp_path / "summary-refused.md"
        env = self.base_env.copy()
        env["GITHUB_STEP_SUMMARY"] = str(summary_file)

        proc = subprocess.run(
            ["./.github/scripts/clone-sibling-heads.sh"],
            cwd=fake_repo,
            env=env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0, "expected refusal when sibling already exists")
        self.assertIn("already exists", proc.stderr)
        self.assertTrue(sentinel.is_file(), "sentinel file must survive untouched")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_content)
        self.assertFalse(
            (ws / "Petrel").exists(),
            "must fail before cloning other siblings",
        )
        self.assertFalse(
            summary_file.exists(),
            "must not write drift summary when preflight refusal fails",
        )

    def test_clone_sibling_heads_refuses_valid_and_dangling_symlinks(self) -> None:
        ws = self.tmp_path / "symlink-heads"
        fake_repo = setup_fake_repo(ws, self.pins)

        # Valid symlink pointing to a directory containing a sentinel file.
        real_dir = self.tmp_path / "real-labyrinth"
        real_dir.mkdir()
        sentinel = real_dir / "SENTINEL.txt"
        sentinel.write_text("symlink-heads-sentinel\n", encoding="utf-8")
        valid_dest = self.tmp_path / "valid-symlink-heads-dest"
        valid_dest.mkdir()
        valid_link = valid_dest / "labyrinth"
        valid_link.symlink_to(real_dir)

        proc = subprocess.run(
            ["./.github/scripts/clone-sibling-heads.sh", "--dest", str(valid_dest)],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already exists", proc.stderr)
        self.assertTrue(valid_link.is_symlink(), "valid symlink must remain untouched")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "symlink-heads-sentinel\n")
        self.assertFalse((valid_dest / "Petrel").exists())

        # Dangling symlink.
        dangling_dest = self.tmp_path / "dangling-symlink-heads-dest"
        dangling_dest.mkdir()
        dangling_link = dangling_dest / "labyrinth"
        dangling_link.symlink_to(self.tmp_path / "does-not-exist")

        proc2 = subprocess.run(
            ["./.github/scripts/clone-sibling-heads.sh", "--dest", str(dangling_dest)],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc2.returncode, 0)
        self.assertIn("already exists", proc2.stderr)
        self.assertTrue(dangling_link.is_symlink(), "dangling symlink must remain untouched")
        self.assertFalse((dangling_dest / "Petrel").exists())

    def test_checkout_siblings_succeeds_in_empty_isolated_dest(self) -> None:
        ws = self.tmp_path / "fresh-checkout-repo"
        fake_repo = setup_fake_repo(ws, self.pins)
        fresh_dest = self.tmp_path / "fresh-dest"

        proc = subprocess.run(
            [
                "./.github/scripts/checkout-siblings.sh",
                "--dest",
                str(fresh_dest),
                "Petrel",
                "labyrinth",
            ],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(run_git(fresh_dest / "Petrel", "rev-parse", "HEAD"), self.petrel_pin)
        self.assertEqual(
            run_git(fresh_dest / "labyrinth", "rev-parse", "HEAD"),
            self.labyrinth_pin,
        )

    def test_clone_sibling_heads_succeeds_in_empty_isolated_dest(self) -> None:
        ws = self.tmp_path / "fresh-heads-repo"
        fake_repo = setup_fake_repo(ws, self.pins)
        fresh_dest = self.tmp_path / "fresh-heads-dest"
        heads_file = self.tmp_path / "heads.json"
        output_file = self.tmp_path / "github_output.txt"
        summary_file = self.tmp_path / "summary.md"

        env = self.base_env.copy()
        env["GITHUB_STEP_SUMMARY"] = str(summary_file)

        proc = subprocess.run(
            [
                "./.github/scripts/clone-sibling-heads.sh",
                "--dest",
                str(fresh_dest),
                "--write-heads",
                str(heads_file),
                "--github-output",
                str(output_file),
            ],
            cwd=fake_repo,
            env=env,
            capture_output=True,
            text=True,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(run_git(fresh_dest / "Petrel", "rev-parse", "HEAD"), self.petrel_head)
        self.assertEqual(
            run_git(fresh_dest / "labyrinth", "rev-parse", "HEAD"),
            self.labyrinth_head,
        )
        heads = json.loads(heads_file.read_text(encoding="utf-8"))
        self.assertEqual(
            heads,
            {"Petrel": self.petrel_head, "labyrinth": self.labyrinth_head},
        )
        outputs = output_file.read_text(encoding="utf-8")
        self.assertIn("drift=true\n", outputs)
        summary = summary_file.read_text(encoding="utf-8")
        self.assertIn("| Petrel |", summary)
        self.assertIn("| labyrinth |", summary)

    def test_checkout_siblings_all_refuses_existing_destinations_and_preserves_sentinel(
        self,
    ) -> None:
        # Default parent directory: pre-populate labyrinth (sorted second after Petrel)
        # to prove --all reaches the destination guard before touching any sibling.
        ws = self.tmp_path / "local-dev-checkout-all"
        fake_repo = setup_fake_repo(ws, self.pins)
        existing_sibling = ws / "labyrinth"
        existing_sibling.mkdir(parents=True)
        sentinel = existing_sibling / "SENTINEL_UNCOMMITTED.txt"
        sentinel_content = "keep-this-local-sibling-work-intact\n"
        sentinel.write_text(sentinel_content, encoding="utf-8")

        proc = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "--all"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc.returncode, 0, "expected refusal when sibling already exists")
        self.assertIn("already exists", proc.stderr)
        self.assertNotIn("mapfile", proc.stderr)
        self.assertTrue(sentinel.is_file(), "sentinel file must survive untouched")
        self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_content)
        self.assertFalse(
            (ws / "Petrel").exists(),
            "must fail before creating or modifying other sibling destinations",
        )

        # Dangling symlink in explicit --dest with --all.
        dangling_dest = self.tmp_path / "dangling-symlink-all-dest"
        dangling_dest.mkdir()
        dangling_link = dangling_dest / "labyrinth"
        dangling_link.symlink_to(self.tmp_path / "does-not-exist")

        proc2 = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "--dest", str(dangling_dest), "--all"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertNotEqual(proc2.returncode, 0)
        self.assertIn("already exists", proc2.stderr)
        self.assertTrue(dangling_link.is_symlink(), "dangling symlink must remain untouched")
        self.assertFalse((dangling_dest / "Petrel").exists())

    def test_checkout_siblings_all_succeeds_in_empty_isolated_dest(self) -> None:
        ws = self.tmp_path / "fresh-checkout-all-repo"
        fake_repo = setup_fake_repo(ws, self.pins)
        fresh_dest = self.tmp_path / "fresh-all-dest"

        proc = subprocess.run(
            ["./.github/scripts/checkout-siblings.sh", "--dest", str(fresh_dest), "--all"],
            cwd=fake_repo,
            env=self.base_env,
            capture_output=True,
            text=True,
        )

        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(run_git(fresh_dest / "Petrel", "rev-parse", "HEAD"), self.petrel_pin)
        self.assertEqual(
            run_git(fresh_dest / "labyrinth", "rev-parse", "HEAD"),
            self.labyrinth_pin,
        )

    def test_checkout_siblings_all_rejects_malformed_manifest_with_visible_error(
        self,
    ) -> None:
        cases = [
            (
                "invalid-second-sha",
                json.dumps(
                    {
                        "Petrel": self.petrel_pin,
                        "labyrinth": "not-a-valid-sha",
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                "invalid 40-char lowercase hex SHA",
            ),
            (
                "invalid-repo-name",
                json.dumps(
                    {
                        "../evil": self.petrel_pin,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                "invalid sibling repository name",
            ),
            ("broken-json", '{"Petrel": "' + self.petrel_pin + '", broken\n', "JSONDecodeError"),
            ("empty-object", "{}\n", "non-empty JSON object"),
            ("non-object-json", '["Petrel"]\n', "non-empty JSON object"),
        ]
        for label, manifest_text, expected_err in cases:
            with self.subTest(case=label):
                ws = self.tmp_path / f"malformed-checkout-{label}"
                fake_repo = setup_fake_repo(ws, self.pins)
                (fake_repo / ".github" / "sibling-pins.json").write_text(
                    manifest_text,
                    encoding="utf-8",
                )
                fresh_dest = self.tmp_path / f"malformed-checkout-dest-{label}"

                proc = subprocess.run(
                    [
                        "./.github/scripts/checkout-siblings.sh",
                        "--dest",
                        str(fresh_dest),
                        "--all",
                    ],
                    cwd=fake_repo,
                    env=self.base_env,
                    capture_output=True,
                    text=True,
                )

                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"expected failure for malformed manifest ({label})",
                )
                self.assertIn(
                    expected_err,
                    proc.stderr,
                    f"expected visible validation error on stderr ({label})",
                )
                self.assertFalse(
                    fresh_dest.exists(),
                    f"must not accept partial output or create destination ({label})",
                )

    def test_clone_sibling_heads_rejects_malformed_manifest_with_visible_error(
        self,
    ) -> None:
        cases = [
            (
                "invalid-second-sha",
                json.dumps(
                    {
                        "Petrel": self.petrel_pin,
                        "labyrinth": "not-a-valid-sha",
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                "invalid SHA",
            ),
            (
                "invalid-repo-name",
                json.dumps(
                    {
                        "../evil": self.petrel_pin,
                    },
                    indent=2,
                    sort_keys=True,
                )
                + "\n",
                "invalid sibling repository name",
            ),
            ("broken-json", '{"Petrel": "' + self.petrel_pin + '", broken\n', "JSONDecodeError"),
            ("empty-object", "{}\n", "non-empty JSON object"),
            ("non-object-json", '["Petrel"]\n', "non-empty JSON object"),
        ]
        for label, manifest_text, expected_err in cases:
            with self.subTest(case=label):
                ws = self.tmp_path / f"malformed-heads-{label}"
                fake_repo = setup_fake_repo(ws, self.pins)
                (fake_repo / ".github" / "sibling-pins.json").write_text(
                    manifest_text,
                    encoding="utf-8",
                )
                fresh_dest = self.tmp_path / f"malformed-heads-dest-{label}"
                summary_file = self.tmp_path / f"malformed-summary-{label}.md"
                env = self.base_env.copy()
                env["GITHUB_STEP_SUMMARY"] = str(summary_file)

                proc = subprocess.run(
                    ["./.github/scripts/clone-sibling-heads.sh", "--dest", str(fresh_dest)],
                    cwd=fake_repo,
                    env=env,
                    capture_output=True,
                    text=True,
                )

                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"expected failure for malformed manifest ({label})",
                )
                self.assertIn(
                    expected_err,
                    proc.stderr,
                    f"expected visible validation error on stderr ({label})",
                )
                self.assertFalse(
                    fresh_dest.exists(),
                    f"must not accept partial output or clone any sibling ({label})",
                )
                self.assertFalse(
                    summary_file.exists(),
                    f"must not write drift summary when manifest parsing fails ({label})",
                )

    def test_helpers_do_not_use_bash4_mapfile(self) -> None:
        for helper in (CHECKOUT_HELPER, CLONE_HEADS_HELPER):
            content = helper.read_text(encoding="utf-8")
            self.assertNotIn("mapfile", content, f"{helper.name} must remain Bash 3.2 compatible")
            self.assertNotIn("readarray", content, f"{helper.name} must remain Bash 3.2 compatible")


if __name__ == "__main__":
    unittest.main(verbosity=2)
