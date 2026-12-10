#!/usr/bin/env python3

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path


ROOT_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = ROOT_DIR / "tests"


def get_changed_files(base: str, head: str) -> set[str]:
    """Return files changed between two Git references."""

    result = subprocess.run(
        ["git", "diff", "--name-only", f"{base}...{head}"],
        cwd=ROOT_DIR,
        capture_output=True,
        text=True,
        check=True,
    )

    return {
        line.strip().replace("\\", "/")
        for line in result.stdout.splitlines()
        if line.strip()
    }


def load_manifests() -> list[tuple[Path, dict]]:
    """Load all detection test manifests."""

    manifests = []

    for manifest_path in sorted(TESTS_DIR.rglob("test.json")):
        try:
            with manifest_path.open(encoding="utf-8") as file:
                manifest = json.load(file)

            if not isinstance(manifest, dict):
                raise ValueError("Manifest must be a JSON object")

            manifests.append((manifest_path, manifest))

        except (OSError, json.JSONDecodeError, ValueError) as error:
            print(
                f"[ERROR] Cannot read {manifest_path}: {error}",
                file=sys.stderr,
            )
            sys.exit(1)

    return manifests


def get_manifest_dependencies(
    manifest: dict,
    manifest_path: Path,
) -> set[str]:
    """Return rule and fixture paths referenced by a manifest."""

    dependencies = set()

    # Rule paths are relative to the repository root.
    rule_path = manifest.get("rule")
    if isinstance(rule_path, str):
        dependencies.add(Path(rule_path).as_posix())

    # Fixture paths are relative to the manifest directory.
    tests = manifest.get("tests", [])
    if not isinstance(tests, list):
        raise ValueError("Manifest 'tests' must be a list")

    for test in tests:
        if not isinstance(test, dict):
            raise ValueError("Each test case must be an object")

        event_file = test.get("event_file")
        if isinstance(event_file, str):
            fixture_path = (
                manifest_path.parent / event_file
            ).resolve()

            dependencies.add(
                fixture_path.relative_to(ROOT_DIR).as_posix()
            )

    return dependencies


def find_affected_suites(
    changed_files: set[str],
    manifests: list[tuple[Path, dict]],
) -> list[str]:
    """Find suites affected by changed rules, manifests or fixtures."""

    affected = set()

    for manifest_path, manifest in manifests:
        relative_manifest = manifest_path.relative_to(ROOT_DIR).as_posix()

        # A modified manifest affects its own suite.
        if relative_manifest in changed_files:
            affected.add(relative_manifest)
            continue

        dependencies = get_manifest_dependencies(manifest, manifest_path)

        # A modified rule or fixture affects every suite referencing it.
        if dependencies.intersection(changed_files):
            affected.add(relative_manifest)

    return sorted(affected)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Detect Wazuh test suites affected by Git changes."
    )
    parser.add_argument("--base", required=True, help="Base Git reference")
    parser.add_argument("--head", required=True, help="Head Git reference")
    args = parser.parse_args()

    try:
        manifests = load_manifests()

        # A zero SHA means this is the first push.
        # Run every available test suite to avoid missing tests.
        if not args.base or set(args.base) == {"0"}:
            print("[INFO] Initial push detected. Selecting all test suites.")
            affected = sorted(
                manifest_path.relative_to(ROOT_DIR).as_posix()
                for manifest_path, _ in manifests
            )
            changed_files = set()
        else:
            changed_files = get_changed_files(args.base, args.head)
            affected = find_affected_suites(changed_files, manifests)

    except (subprocess.CalledProcessError, ValueError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1

    matrix = {
        "include": [
            {"manifest": manifest}
            for manifest in affected
        ]
    }

    output = {
        "has_suites": str(bool(affected)).lower(),
        "matrix": json.dumps(matrix),
    }

    print("Changed files:")
    for path in sorted(changed_files):
        print(f"  - {path}")

    print("\nAffected suites:")
    if affected:
        for manifest in affected:
            print(f"  - {manifest}")
    else:
        print("  None")

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as file:
            for key, value in output.items():
                file.write(f"{key}={value}\n")

    print("\nGitHub Actions outputs:")
    print(json.dumps(output, indent=2))

    return 0


if __name__ == "__main__":
    sys.exit(main())
