#!/usr/bin/env bash
set -Eeuo pipefail

CONTAINER="${1:?Container name required}"
RULE_PATH="${2:?Rule path required}"
EVENT_FILE="${3:?Event file required}"
EXPECTED_RESULT="${4:?Expected result required}"

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

RULE_FILE="$ROOT_DIR/$RULE_PATH"

echo "==> Checking prerequisites"

docker inspect "$CONTAINER" >/dev/null
test -f "$RULE_FILE"
test -f "$EVENT_FILE"

if [[ "$EXPECTED_RESULT" != "trigger" &&
      "$EXPECTED_RESULT" != "no_trigger" ]]; then
    echo "[ERROR] Expected result must be trigger or no_trigger"
    exit 1
fi

if ! python -m json.tool "$EVENT_FILE" >/dev/null; then
    echo "[ERROR] Invalid JSON event"
    exit 1
fi

echo "==> Extracting rule IDs"

RULE_IDS_OUTPUT="$(python - "$RULE_FILE" <<'PY'
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()

for rule in root.iter("rule"):
    rule_id = rule.get("id")
    if rule_id:
        print(rule_id)
PY
)"

mapfile -t RULE_IDS <<< "$RULE_IDS_OUTPUT"

if [[ ${#RULE_IDS[@]} -eq 0 ]]; then
    echo "[ERROR] No rule IDs found in $RULE_PATH"
    exit 1
fi

echo "Rules under test: ${RULE_IDS[*]}"
echo "Expected behavior: $EXPECTED_RESULT"

echo "==> Running detection test"

if ! OUTPUT="$(docker exec -i "$CONTAINER" \
    /var/ossec/bin/wazuh-logtest < "$EVENT_FILE" 2>&1)"; then
    echo "$OUTPUT"
    echo "[ERROR] wazuh-logtest execution failed"
    exit 1
fi

echo "$OUTPUT"


PHASE3_OUTPUT="$(sed -n \
    '/\*\*Phase 3: Completed filtering (rules)\./,$p' \
    <<< "$OUTPUT")"

MATCHED_RULES=()
MATCHED_LEVELS=()
MATCHED_DESCRIPTIONS=()
MATCHED_DETAILS=()

for rule_id in "${RULE_IDS[@]}"; do
    RULE_BLOCK="$(awk -v id="$rule_id" '
        $0 ~ "id: \047" id "\047" {
            capture=1
        }
        capture {
            print
        }
        capture && $1 == "groups:" {
            exit
        }
    ' <<< "$PHASE3_OUTPUT")"

    if [[ -z "$RULE_BLOCK" ]]; then
        continue
    fi

    MATCHED_LEVEL="$(awk '
        $1 == "level:" {
            gsub(/\047/, "", $2)
            print $2
            exit
        }
    ' <<< "$RULE_BLOCK")"


MATCHED_DESCRIPTION="$(
RULE_BLOCK="$RULE_BLOCK" python - <<'PY'
import os
import re

block = os.environ["RULE_BLOCK"]

match = re.search(
    r"^[ \t]*description: '(.*?)'[ \t]*$",
    block,
    re.MULTILINE | re.DOTALL
)

if match:
    print(" ".join(match.group(1).split()))
PY
)"



    MATCHED_RULES+=("$rule_id")
    MATCHED_LEVELS+=("${MATCHED_LEVEL:-N/A}")
    MATCHED_DESCRIPTIONS+=("${MATCHED_DESCRIPTION:-N/A}")
    MATCHED_DETAILS+=("Rule ID: $rule_id | Level: ${MATCHED_LEVEL:-N/A} | Description: ${MATCHED_DESCRIPTION:-N/A}")
done

if [[ ${#MATCHED_RULES[@]} -gt 0 ]]; then
    ACTUAL_RESULT="trigger"
else
    ACTUAL_RESULT="no_trigger"
fi


if [[ "$ACTUAL_RESULT" == "$EXPECTED_RESULT" ]]; then
    TEST_STATUS="PASS"
else
    TEST_STATUS="FAIL"
fi

# Export structured test result for the Python runner
CI_RESULT_JSON="$(
    RULE_PATH="$RULE_PATH" \
    RULE_IDS_DATA="$(printf '%s\n' "${RULE_IDS[@]}")" \
    EXPECTED_RESULT="$EXPECTED_RESULT" \
    ACTUAL_RESULT="$ACTUAL_RESULT" \
    TEST_STATUS="$TEST_STATUS" \
    MATCHED_RULES_DATA="$(printf '%s\n' "${MATCHED_RULES[@]}")" \
    MATCHED_LEVELS_DATA="$(printf '%s\n' "${MATCHED_LEVELS[@]}")" \
    MATCHED_DESCRIPTIONS_DATA="$(printf '%s\n' "${MATCHED_DESCRIPTIONS[@]}")" \
    python - <<'PY'
import json
import os

def read_lines(name):
    return [
        line for line in os.environ[name].splitlines()
        if line
    ]

rule_ids = read_lines("RULE_IDS_DATA")
matched_ids = read_lines("MATCHED_RULES_DATA")
matched_levels = read_lines("MATCHED_LEVELS_DATA")
matched_descriptions = read_lines("MATCHED_DESCRIPTIONS_DATA")

result = {
    "rule_path": os.environ["RULE_PATH"],
    "rule_ids": rule_ids,
    "expected": os.environ["EXPECTED_RESULT"],
    "actual": os.environ["ACTUAL_RESULT"],
    "status": os.environ["TEST_STATUS"],
    "matched_rules": [
        {
            "id": rule_id,
            "level": level,
            "description": description,
        }
        for rule_id, level, description in zip(
            matched_ids,
            matched_levels,
            matched_descriptions,
        )
    ],
}

print(json.dumps(result))
PY
)"

echo "CI_RESULT_JSON:$CI_RESULT_JSON"


echo
echo "========== DETECTION TEST RESULT =========="
echo "Rule file:        $RULE_PATH"
echo "Rules under test: ${RULE_IDS[*]}"
echo "Expected:         $EXPECTED_RESULT"
echo "Actual:           $ACTUAL_RESULT"

if [[ ${#MATCHED_RULES[@]} -gt 0 ]]; then
    echo "Matched rules:"
    for detail in "${MATCHED_DETAILS[@]}"; do
        echo "  - $detail"
    done
else
    echo "Matched rules:    None"
fi

echo "Verdict:          $TEST_STATUS"
echo "==========================================="

if [[ "$TEST_STATUS" == "FAIL" ]]; then
    echo "[FAIL] Actual detection behavior did not match expectations"
    exit 1
fi

echo "[PASS] Detection behavior matches expectations"
