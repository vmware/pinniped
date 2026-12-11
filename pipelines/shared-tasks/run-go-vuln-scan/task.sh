#!/usr/bin/env bash

# Copyright 2020-2026 the Pinniped contributors. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

go version

if ! command -v jq >/dev/null; then
  echo "Installing jq..."
  if ! (apt-get update -y && apt-get install -y jq) >/tmp/install-jq.log 2>&1; then
    cat /tmp/install-jq.log
    exit 1
  fi
fi
jq --version

go install golang.org/x/vuln/cmd/govulncheck@latest

# IGNORED_VULNERABILITIES is an optional multi-line string of Go vulnerability IDs to ignore,
# e.g. GO-2026-1234. Use one ID per line. Anything after a "#" is a comment, so please add a
# comment explaining why each ID is safe to ignore.
ignored_ids="$(awk '{ sub(/#.*/, ""); for (i = 1; i <= NF; i++) print $i }' <<<"${IGNORED_VULNERABILITIES:-}" | LC_ALL=C sort -u)"
for id in $ignored_ids; do
  if [[ ! "$id" =~ ^GO-[0-9]{4}-[0-9]+$ ]]; then
    echo "ERROR: Invalid entry in IGNORED_VULNERABILITIES: \"$id\". Entries must be Go vulnerability IDs, e.g. GO-2026-1234."
    exit 1
  fi
done

cd pinniped

opts=(-test -format json)
if [[ -n "${BUILD_TAGS:-}" ]]; then
  opts+=(-tags "${BUILD_TAGS}")
fi
opts+=(./...)

results_file="$(mktemp)"

# When using json output, govulncheck exits 0 even when it finds vulnerabilities,
# but it still exits non-zero when it fails to run, which will fail this script.
echo "Running govulncheck ${opts[*]}"
govulncheck "${opts[@]}" >"$results_file"

# The json output is a stream of objects. Each "finding" object has a trace. When the first frame
# of the trace includes a function name, then the vulnerable function is reachable from our code.
# These are the same findings that cause govulncheck's default text output mode to exit non-zero.
# Findings without a function name are in packages or modules that we import/require, but which
# govulncheck has determined that our code does not call, so we do not fail on those.
jq_called_findings='[.[] | select(.finding) | .finding | select((.trace[0].function // "") != "")]'

# Prints the IDs of all called vulnerabilities, one per line.
jq_called_ids="${jq_called_findings}"' | map(.osv) | unique | .[]'

# Prints a report of the called vulnerabilities whose IDs are in $ids, grouped by vulnerability ID.
jq_report='
  (map(select(.osv) | {key: .osv.id, value: .osv}) | from_entries) as $osvs
  | '"${jq_called_findings}"'
  | map(select(.osv | IN($ids[])))
  | group_by(.osv)
  | .[]
  | .[0].osv as $id
  | "Vulnerability \($id): \($osvs[$id].summary // "")",
    "  More info: https://pkg.go.dev/vuln/\($id)",
    "  Module: \(.[0].trace[0].module)",
    "  Found in: \(.[0].trace[0].module)@\(.[0].trace[0].version // "unknown")",
    "  Fixed in: \(if .[0].fixed_version then "\(.[0].trace[0].module)@\(.[0].fixed_version)" else "N/A" end)",
    "  Example traces found:",
    (to_entries[] | .key as $i | .value.trace | reverse | to_entries[] |
      "    \(if .key == 0 then "#\($i + 1):" else "   " end) \(.value.package).\(if .value.receiver then "\(.value.receiver)." else "" end)\(.value.function) (\(.value.position.filename // "unknown"):\(.value.position.line // 0))"),
    ""
'

called_ids="$(jq -r -s "$jq_called_ids" "$results_file" | LC_ALL=C sort -u)"
# Split the called IDs into those which are ignored and those which are not.
ignored_called_ids="$(LC_ALL=C comm -12 <(echo "$called_ids") <(echo "$ignored_ids") | sed '/^$/d')"
unignored_called_ids="$(LC_ALL=C comm -23 <(echo "$called_ids") <(echo "$ignored_ids") | sed '/^$/d')"
# Ignore list entries which were not found, which might be candidates for removal from the ignore list.
unused_ignored_ids="$(LC_ALL=C comm -13 <(echo "$called_ids") <(echo "$ignored_ids") | sed '/^$/d')"

to_json_array() {
  jq -c -n --arg ids "$1" '$ids | split("\n") | map(select(. != ""))'
}

echo
if [[ -n "$ignored_called_ids" ]]; then
  echo "=== Ignored vulnerabilities called by the code (configured by IGNORED_VULNERABILITIES) ==="
  echo
  jq -r -s --argjson ids "$(to_json_array "$ignored_called_ids")" "$jq_report" "$results_file"
fi

if [[ -n "$unused_ignored_ids" ]]; then
  echo "WARNING: These IDs in IGNORED_VULNERABILITIES were not found by govulncheck, so they could be removed from the ignore list:"
  echo "$unused_ignored_ids"
  echo
fi

if [[ -z "$unignored_called_ids" ]]; then
  echo "SUCCESS: govulncheck found no unignored vulnerabilities which are called by the code."
  exit 0
fi

echo "=== Vulnerabilities called by the code ==="
echo
jq -r -s --argjson ids "$(to_json_array "$unignored_called_ids")" "$jq_report" "$results_file"

echo "FAILED: govulncheck found $(wc -l <<<"$unignored_called_ids" | tr -d ' ') unignored vulnerabilities which are called by the code:"
echo "$unignored_called_ids"
echo
echo "If any of these vulnerabilities are not exploitable by Pinniped's business logic, they may be added"
echo "to the IGNORED_VULNERABILITIES param of this task in the pipeline definition, with a comment explaining why."
exit 1
