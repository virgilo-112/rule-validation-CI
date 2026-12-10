#!/usr/bin/env python3

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import argparse
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = ROOT_DIR / "tests"

COMPOSE_FILE = ROOT_DIR / "staging" / "compose.suite.yaml"
PREPARE_SCRIPT = ROOT_DIR / "staging" / "scripts" / "prepare-suite.sh"
EVENT_SCRIPT = ROOT_DIR / "staging" / "scripts" / "test-event.sh"

BASE_RULE = "/var/ossec/ruleset/rules/0575-win-base_rules.xml"
BACKUP_RULE = "/tmp/0575-win-base_rules.xml.ci-backup"


def run_command(command, **kwargs):
    return subprocess.run(command, cwd=ROOT_DIR, check=False, **kwargs)


def is_inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def load_events(event_path: Path) -> list[dict]:
    data = json.loads(event_path.read_text(encoding="utf-8"))

    if isinstance(data, dict):
        events = [data]
    elif isinstance(data, list) and data:
        events = data
    else:
        raise ValueError(
            "Event file must contain a JSON object or non-empty array"
        )

    if not all(isinstance(event, dict) for event in events):
        raise ValueError("Every event must be a JSON object")

    return events


def validate_manifest(manifest_path: Path):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    compatibility = manifest.get("logtest_compatibility", "none")

    if compatibility not in ("none", "windows_eventchannel_json"):
        raise ValueError(
            f"Unsupported logtest compatibility mode: {compatibility}"
        )

    rule_path = (ROOT_DIR / manifest["rule"]).resolve()
    rules_dir = (ROOT_DIR / "rules").resolve()

    if not is_inside(rule_path, rules_dir) or not rule_path.is_file():
        raise ValueError("Rule must be an existing file inside rules/")

    if rule_path.suffix != ".xml":
        raise ValueError("Rule file must have an .xml extension")

    test_cases = manifest["tests"]

    if not isinstance(test_cases, list) or not test_cases:
        raise ValueError("Manifest must contain at least one test case")

    validated_cases = []

    for case in test_cases:
        if not isinstance(case, dict):
            raise ValueError("Every test case must be a JSON object")

        name = case.get("name", "Unnamed test")
        expected = case.get("expected")
        event_file = case.get("event_file")

        if expected not in ("trigger", "no_trigger"):
            raise ValueError(f"{name}: invalid expected result")

        if not isinstance(event_file, str) or not event_file:
            raise ValueError(f"{name}: missing event_file")

        event_path = (manifest_path.parent / event_file).resolve()

        if not is_inside(event_path, manifest_path.parent.resolve()):
            raise ValueError(f"{name}: event file escapes the test suite")

        if not event_path.is_file():
            raise ValueError(f"{name}: event file not found")

        events = load_events(event_path)
        validated_cases.append((name, expected, events))

    return rule_path, validated_cases, compatibility


def make_project_name(manifest_path: Path) -> str:
    relative = str(manifest_path.relative_to(ROOT_DIR))
    slug = re.sub(r"[^a-z0-9]+", "-", relative.lower()).strip("-")
    digest = hashlib.sha256(relative.encode()).hexdigest()[:8]

    return f"wazuh-suite-{slug[:40]}-{digest}"


def wait_for_manager(container: str, timeout: int = 300) -> bool:
    print("==> Waiting for initial Wazuh Manager startup", flush=True)

    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        result = run_command(
            [
                "docker", "exec", container,
                "/var/ossec/bin/wazuh-control", "status",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )

        if "wazuh-analysisd is running" in result.stdout:
            print("Wazuh analysis engine is ready", flush=True)
            return True

        time.sleep(5)

    print("[ERROR] Initial Manager startup timed out", flush=True)
    run_command(["docker", "logs", "--tail", "100", container])
    return False


def cleanup_suite(compose_command: list[str], container: str | None):
    print("\n==> Cleaning up suite Manager", flush=True)

    if container:
        run_command([
            "docker", "exec", container,
            "sh", "-c",
            f"if [ -f '{BACKUP_RULE}' ]; then "
            f"cp '{BACKUP_RULE}' '{BASE_RULE}' && "
            f"rm -f '{BACKUP_RULE}'; fi",
        ])

    run_command(compose_command + ["down", "--volumes", "--remove-orphans"])


def run_manifest(manifest_path: Path) -> list[dict]:
    suite_name = str(manifest_path.relative_to(ROOT_DIR))

    print(f"\n{'=' * 60}", flush=True)
    print(f"Test suite: {suite_name}", flush=True)
    print(f"{'=' * 60}", flush=True)

    results = []

    try:
        rule_path, test_cases, compatibility = validate_manifest(manifest_path)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as error:
        print(f"[ERROR] Invalid manifest: {error}", flush=True)
        return [{
            "suite": suite_name,
            "test": "Manifest validation",
            "status": "FAIL",
        }]

    project = make_project_name(manifest_path)

    compose_command = [
        "docker", "compose",
        "-p", project,
        "-f", str(COMPOSE_FILE),
    ]

    container = None

    try:
        print("==> Starting isolated suite Manager", flush=True)

        started = run_command(compose_command + ["up", "-d"])

        if started.returncode != 0:
            raise RuntimeError("Could not start suite Manager")

        result = run_command(
            compose_command + ["ps", "-q", "wazuh-staging"],
            stdout=subprocess.PIPE,
            text=True,
        )

        container = result.stdout.strip()

        if not container:
            raise RuntimeError("Could not retrieve suite container ID")

        if not wait_for_manager(container):
            raise RuntimeError("Suite Manager did not become ready")

        relative_rule_path = str(rule_path.relative_to(ROOT_DIR))

        prepared = run_command([
            "bash",
            str(PREPARE_SCRIPT),
            container,
            relative_rule_path,
            compatibility,
        ])

        if prepared.returncode != 0:
            raise RuntimeError("Suite preparation failed")

        for name, expected, events in test_cases:
            print(
                f"\n--- {name} ({len(events)} event(s)) ---",
                flush=True,
            )

            for index, event in enumerate(events, start=1):
                print(
                    f"\nEvent {index}/{len(events)}",
                    flush=True,
                )

                with tempfile.NamedTemporaryFile(
                    mode="w",
                    suffix=".json",
                    encoding="utf-8",
                    delete=False,
                ) as temp_file:
                    json.dump(event, temp_file)
                    temp_path = Path(temp_file.name)

                try:

                    completed = run_command(
                        [
                            "bash",
                            str(EVENT_SCRIPT),
                            container,
                            relative_rule_path,
                            str(temp_path),
                            expected,
                        ],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                    )

                    # Preserve the original console output
                    print(completed.stdout, end="", flush=True)

                    status = "PASS" if completed.returncode == 0 else "FAIL"

                    # Extract structured event results from Bash
                    event_result = {}

                    for line in completed.stdout.splitlines():
                        if line.startswith("CI_RESULT_JSON:"):
                            try:
                                event_result = json.loads(
                                    line.removeprefix("CI_RESULT_JSON:")
                                )
                            except json.JSONDecodeError:
                                print("[WARNING] Invalid JSON result from test-event.sh")

                            break
                finally:
                    temp_path.unlink(missing_ok=True)

                results.append({
                    "suite": suite_name,
                    "test": name,
                    "event": index,
                    "expected": expected,
                    "status": status,
                    **event_result,
                })
    except (RuntimeError, OSError) as error:
        print(f"[ERROR] {error}", flush=True)
        results.append({
            "suite": suite_name,
            "test": "Suite execution",
            "status": "FAIL",
        })

    finally:
        cleanup_suite(compose_command, container)

    return results



def main():
    parser = argparse.ArgumentParser(
        description="Run Wazuh detection test suites"
    )
    parser.add_argument(
        "--manifest",
        help="Run only the specified test manifest",
    )
    args = parser.parse_args()

    for required in (COMPOSE_FILE, PREPARE_SCRIPT, EVENT_SCRIPT):
        if not required.is_file():
            print(f"[ERROR] Required file not found: {required}")
            return 1

    if args.manifest:
        manifest_path = (ROOT_DIR / args.manifest).resolve()

        if not is_inside(manifest_path, TESTS_DIR.resolve()):
            print("[ERROR] Manifest must be inside tests/")
            return 1

        if manifest_path.name != "test.json" or not manifest_path.is_file():
            print("[ERROR] Manifest must be an existing test.json file")
            return 1

        manifests = [manifest_path]
    else:
        manifests = sorted(TESTS_DIR.rglob("test.json"))

    if not manifests:
        print("[ERROR] No test manifests found.")
        return 1

    all_results = []

    for manifest in manifests:
        all_results.extend(run_manifest(manifest))

    passed = sum(r["status"] == "PASS" for r in all_results)
    failed = sum(r["status"] == "FAIL" for r in all_results)

    print("\n" + "=" * 60)
    print("DETECTION TEST SUITE SUMMARY")
    print("=" * 60)

    for result in all_results:
        event_number = result.get("event", "?")
        expected = result.get("expected", "N/A")
        actual = result.get("actual", "N/A")

        print(
            f"\n[{result['status']}] "
            f"{result['suite']} :: {result['test']}"
        )
        print(f"  Event:    {event_number}")
        print(f"  Expected: {expected}")
        print(f"  Actual:   {actual}")

        matched_rules = result.get("matched_rules", [])

        if matched_rules:
            print("  Matched rules:")

            for rule in matched_rules:
                print(
                    f"    - ID: {rule['id']} | "
                    f"Level: {rule['level']} | "
                    f"Description: {rule['description']}"
                )
        else:
            print("  Matched rules: None")


    print("-" * 60)
    print(f"Total: {len(all_results)} | Passed: {passed} | Failed: {failed}")
    print("=" * 60)

    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
