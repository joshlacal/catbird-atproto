#!/usr/bin/env python3
"""Project the shared core/overlay corpus through mls-codegen reproducibly.

Checkpoint this repository with jj before `generate`. The `check` action writes
only to temporary staging and verifies the complete committed generated tree.
The `verify-surface` action checks that `src/generated/` matches the modules
declared in `pub mod generated` in `src/lib.rs` without running `gen-lexicons`.
"""

import argparse
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]

# Top-level generated modules compiled by `pub mod generated` in `src/lib.rs`.
# Keep passing both lexicon directories to `gen-lexicons` so cross-namespace
# references resolve during code generation, then prune staged output to this
# allowlist before formatting and committing.
ALLOWED_TOP_LEVEL_MODULES = frozenset({
    "app_bsky",
    "blue_catbird",
    "builder_types",
    "com_atproto",
    "site_standard",
})


def fingerprint(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file()}


def prune_stage(stage):
    for entry in sorted(stage.iterdir()):
        is_allowed_dir = (
            entry.is_dir()
            and not entry.is_symlink()
            and entry.name in ALLOWED_TOP_LEVEL_MODULES
        )
        is_allowed_file = (
            entry.is_file()
            and not entry.is_symlink()
            and entry.suffix == ".rs"
            and entry.stem in ALLOWED_TOP_LEVEL_MODULES
        )
        if is_allowed_dir or is_allowed_file:
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()

    missing = sorted(
        module for module in ALLOWED_TOP_LEVEL_MODULES
        if not (stage / f"{module}.rs").is_file()
        and not (stage / module / "mod.rs").is_file()
    )
    if missing:
        raise ValueError(f"Expected allowlisted generated modules missing from stage: {missing}")


def declared_generated_modules(lib_rs):
    source = lib_rs.read_text()
    match = re.search(r"\bpub\s+mod\s+generated\s*\{", source)
    if not match:
        raise ValueError(f"Could not find `pub mod generated {{ ... }}` in {lib_rs}")
    depth = 1
    pos = match.end()
    while pos < len(source) and depth > 0:
        ch = source[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        pos += 1
    if depth != 0:
        raise ValueError(f"Unclosed `pub mod generated` block in {lib_rs}")
    block = source[match.end():pos - 1]
    block_no_comments = re.sub(r"//.*", "", block)
    return frozenset(re.findall(r"\bpub\s+mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", block_no_comments))


def verify_surface(root=ROOT):
    lib_rs = root / "src/lib.rs"
    target = root / "src/generated"
    declared = declared_generated_modules(lib_rs)
    if declared != ALLOWED_TOP_LEVEL_MODULES:
        only_lib = sorted(declared - ALLOWED_TOP_LEVEL_MODULES)
        only_script = sorted(ALLOWED_TOP_LEVEL_MODULES - declared)
        raise SystemExit(
            f"Allowlist drift between src/lib.rs and Scripts/regenerate.py: "
            f"only in src/lib.rs={only_lib}, only in regenerate.py={only_script}"
        )

    if not target.is_dir():
        raise SystemExit(f"Generated directory not found: {target}")

    unexpected = []
    for entry in sorted(target.iterdir()):
        if entry.is_symlink():
            unexpected.append(entry.name)
            continue
        if entry.is_dir():
            if entry.name not in declared or (
                not (target / f"{entry.name}.rs").is_file()
                and not (entry / "mod.rs").is_file()
            ):
                unexpected.append(f"{entry.name}/")
        elif entry.is_file():
            if entry.suffix != ".rs" or entry.stem not in declared:
                unexpected.append(entry.name)
        else:
            unexpected.append(entry.name)

    missing = sorted(
        module for module in declared
        if not (target / f"{module}.rs").is_file()
        and not (target / module / "mod.rs").is_file()
    )
    if unexpected or missing:
        details = []
        if unexpected:
            details.append(f"unexpected top-level entries in src/generated/: {unexpected}")
        if missing:
            details.append(f"declared modules missing from src/generated/: {missing}")
        raise SystemExit("Generated surface check failed: " + "; ".join(details))

    rs_count = sum(1 for p in target.rglob("*.rs") if p.is_file())
    print(f"Surface verified: {len(declared)} declared modules, {rs_count} generated .rs files")


def normalize_projection(stage):
    # Namespace feature gates belong to the reproducible projection rather than
    # one-off edits to the generated module index. mls-codegen has no option to
    # gate a namespace module behind a Cargo feature. Byte codecs for named bytes refs and the
    # raw labyrinthRelay output codec come from mls-codegen itself.
    index = stage / "com_atproto.rs"
    text = index.read_text()
    for namespace in ["space", "memberspace", "managedspace", "personalspace"]:
        marker = f"pub mod {namespace};"
        if text.count(marker) != 1:
            raise ValueError(f"Expected one generated {namespace} module")
        text = text.replace(marker, '#[cfg(feature = "namespace-atproto-space")]\n' + marker)
    index.write_text(text)


def format_schema_comment(match):
    # The same descriptions also appear in runtime schema strings. Only the
    # /// comments are Markdown consumed by rustdoc.
    comment = match.group(2)
    comment = re.sub(r"^(\[I\d+\])(?= )", r"`\1`", comment)
    # Quoted record-key and signing-input formats contain <placeholders>.
    comment = re.sub(r"(?<!`)'([^'`\n]*<[^'<>`\n]+>[^'`\n]*)'(?!`)", r"`\1`", comment)
    comment = re.sub(r"\(ex: (https?://[^\s<>()`]+)\)", r"(ex: <\1>)", comment)
    return match.group(1) + comment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["generate", "check", "verify-surface"])
    parser.add_argument("--generator", type=Path, help="Built mls-codegen gen-lexicons executable")
    parser.add_argument("--core-lexicons", type=Path, default=ROOT.parent / "Petrel/generator/lexicons")
    parser.add_argument("--overlay-lexicons", type=Path, default=ROOT.parent / "PetrelCatbird/lexicons")
    args = parser.parse_args()
    if args.action == "verify-surface":
        verify_surface()
        return
    if args.generator is None:
        parser.error("--generator is required for generate and check")

    staging = Path(tempfile.mkdtemp(prefix="catbird-atproto-codegen-"))
    stage = staging / "generated"
    subprocess.run([str(args.generator.resolve()), "--lexdir", str(args.core_lexicons),
                    "--lexdir", str(args.overlay_lexicons), "--outdir", str(stage)], check=True)
    prune_stage(stage)
    normalize_projection(stage)
    paths = sorted(stage.rglob("*.rs"))
    for offset in range(0, len(paths), 80):
        subprocess.run(["rustfmt", "--edition", "2021", *map(str, paths[offset:offset + 80])], check=True)
    for path in paths:
        source = path.read_text()
        rendered = re.sub(r"^([ \t]*/// )(.*)$", format_schema_comment, source, flags=re.MULTILINE)
        if rendered != source:
            path.write_text(rendered)
    target = ROOT / "src/generated"
    if args.action == "check":
        expected, actual = fingerprint(stage), fingerprint(target)
        if expected != actual:
            changed = sorted(name for name in expected.keys() | actual.keys()
                             if expected.get(name) != actual.get(name))
            raise SystemExit(f"Generated projection differs: {changed}")
        print(f"Roundtrip verified: {len(expected)} generated files")
    else:
        if target.exists():
            shutil.move(str(target), str(staging / "previous"))
        shutil.move(str(stage), str(target))
        print(f"Generated {len(paths)} Rust files; previous tree retained at {staging / 'previous'}")


if __name__ == "__main__":
    main()
