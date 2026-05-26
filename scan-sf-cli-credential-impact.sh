#!/usr/bin/env bash
#
# scan-sf-cli-credential-impact.sh
#
# Scans a repository for code likely to break — or to need review — when
# Salesforce CLI redacts accessToken, sfdxAuthUrl, and password from standard
# command outputs on May 27, 2026.
#
# Reference: sfdc.co/cli-credential-auth-command-changes
#
# Usage:
#   scan-sf-cli-credential-impact.sh [ROOT_DIR] [OUTPUT_FILE]
#   scan-sf-cli-credential-impact.sh -h | --help
#
# Exit codes:
#   0  No CRITICAL or HIGH findings
#   1  Usage / environment error
#   2  At least one CRITICAL or HIGH finding

set -euo pipefail

# -------------------------------------------------------------------
# Help / usage
# -------------------------------------------------------------------

print_help() {
  cat <<'HELP'
scan-sf-cli-credential-impact.sh — Salesforce CLI credential-redaction impact scanner

USAGE
  scan-sf-cli-credential-impact.sh [ROOT_DIR] [OUTPUT_FILE]
  scan-sf-cli-credential-impact.sh -h | --help

ARGUMENTS
  ROOT_DIR      Directory to scan (default: .)
  OUTPUT_FILE   Markdown report path (default: sf-cli-credential-impact-report.md)

SEVERITY MODEL
  CRITICAL  Affected sf/sfdx command combined with secret-field extraction on
            the same line (jq, child_process, subprocess, env capture, table
            parsing). Highly likely to break after May 27, 2026.
  HIGH      Uses an affected sf/sfdx command, but parsing intent is unclear.
            Will only break if the output is parsed for accessToken,
            sfdxAuthUrl, or password.
  MEDIUM    --json on affected commands, SF_TEMP_SHOW_SECRETS workaround,
            new sf org auth show-* commands, CI exposure patterns, or reads of
            local .sf/.sfdx auth files.
  LOW       General sf/sfdx CLI usage inventory. Non-breaking.

EXIT CODES
  0  No CRITICAL or HIGH findings
  1  Usage / environment error
  2  At least one CRITICAL or HIGH finding
HELP
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  print_help
  exit 0
fi

ROOT_DIR="${1:-.}"
OUTPUT_FILE="${2:-sf-cli-credential-impact-report.md}"

# -------------------------------------------------------------------
# Environment validation
# -------------------------------------------------------------------

for cmd in find grep xargs awk sort sed; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: '$cmd' is required but not found in PATH." >&2
    exit 1
  fi
done

if [[ ! -d "$ROOT_DIR" ]]; then
  echo "ERROR: ROOT_DIR '$ROOT_DIR' does not exist or is not a directory." >&2
  exit 1
fi

OUTPUT_DIR="$(dirname -- "$OUTPUT_FILE")"
if [[ ! -d "$OUTPUT_DIR" ]]; then
  echo "ERROR: Output directory '$OUTPUT_DIR' does not exist." >&2
  exit 1
fi
if [[ ! -w "$OUTPUT_DIR" ]]; then
  echo "ERROR: Output directory '$OUTPUT_DIR' is not writable." >&2
  exit 1
fi

# Resolve to absolute path so prefix-stripping in the report is predictable
# even when ROOT_DIR is a relative path like "." or "./foo".
if command -v realpath >/dev/null 2>&1; then
  ROOT_DIR="$(realpath "$ROOT_DIR")"
else
  ROOT_DIR="$(cd "$ROOT_DIR" && pwd)"
fi

TMP_DIR="$(mktemp -d)"
MATCHES_FILE="$TMP_DIR/matches.tsv"
FILES_LIST="$TMP_DIR/files.lst"

trap 'rm -rf "$TMP_DIR"' EXIT

: > "$MATCHES_FILE"
: > "$FILES_LIST"

# -------------------------------------------------------------------
# File selection (single pass)
# -------------------------------------------------------------------

# Source-ish files we care about, plus CI/build wrappers by name. Uses
# -name patterns (not -regex) so behavior is identical on BSD (macOS) and
# GNU find without needing -E or -regextype flags.
NAME_PATTERNS=(
  "*.sh" "*.bash" "*.zsh"
  "*.js" "*.jsx" "*.ts" "*.tsx" "*.mjs" "*.cjs"
  "*.py" "*.rb" "*.go" "*.java" "*.kt" "*.groovy"
  "*.yml" "*.yaml" "*.json" "*.toml" "*.env" "*.properties"
  "*.md" "*.txt" "*.xml" "*.tf" "*.gradle"
  "*.ps1" "*.bat" "*.cmd"
  "Dockerfile" "Jenkinsfile" "Makefile"
  ".gitlab-ci.yml" ".gitlab-ci.yaml"
  "package.json" "sfdx-project.json"
)

EXCLUDE_DIRS=(
  ".git"
  "node_modules"
  "dist"
  "build"
  "coverage"
  ".next"
  ".angular"
  ".turbo"
  ".cache"
  ".venv"
  "venv"
  "__pycache__"
  "target"
)

# Build the prune expression for find: ( -name a -o -name b -o ... )
FIND_PRUNE_EXPR=()
for d in "${EXCLUDE_DIRS[@]}"; do
  if (( ${#FIND_PRUNE_EXPR[@]} > 0 )); then
    FIND_PRUNE_EXPR+=( -o )
  fi
  FIND_PRUNE_EXPR+=( -name "$d" )
done

# Build the file-name match expression: ( -name p1 -o -name p2 -o ... )
FIND_NAME_EXPR=()
for p in "${NAME_PATTERNS[@]}"; do
  if (( ${#FIND_NAME_EXPR[@]} > 0 )); then
    FIND_NAME_EXPR+=( -o )
  fi
  FIND_NAME_EXPR+=( -name "$p" )
done

find "$ROOT_DIR" \
  \( "${FIND_PRUNE_EXPR[@]}" \) -type d -prune -o \
  -type f \( "${FIND_NAME_EXPR[@]}" \) \
  -print0 > "$FILES_LIST" 2>/dev/null || true

if [[ ! -s "$FILES_LIST" ]]; then
  echo "WARNING: No scannable files found under '$ROOT_DIR'." >&2
fi

# -------------------------------------------------------------------
# Match helpers
# -------------------------------------------------------------------

add_match() {
  local severity="$1"
  local category="$2"
  local file="$3"
  local line="$4"
  local evidence="$5"
  local recommendation="$6"

  evidence="$(printf '%s' "$evidence" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | tr '\t' ' ')"
  recommendation="$(printf '%s' "$recommendation" | tr '\t' ' ')"

  printf "%s\t%s\t%s\t%s\t%s\t%s\n" \
    "$severity" "$category" "$file" "$line" "$evidence" "$recommendation" >> "$MATCHES_FILE"
}

# scan_pattern <severity> <category> <regex> <recommendation>
scan_pattern() {
  local severity="$1"
  local category="$2"
  local regex="$3"
  local recommendation="$4"

  [[ -s "$FILES_LIST" ]] || return 0

  while IFS=: read -r file line evidence; do
    [[ -z "${file:-}" ]] && continue
    add_match "$severity" "$category" "$file" "$line" "$evidence" "$recommendation"
  done < <(
    xargs -0 grep -nE -- "$regex" < "$FILES_LIST" 2>/dev/null || true
  )
}

# scan_pattern_filter <severity> <category> <regex> <exclude_regex> <recommendation>
# Match <regex>, but drop lines that also match <exclude_regex>.
scan_pattern_filter() {
  local severity="$1"
  local category="$2"
  local regex="$3"
  local exclude_regex="$4"
  local recommendation="$5"

  [[ -s "$FILES_LIST" ]] || return 0

  while IFS=: read -r file line evidence; do
    [[ -z "${file:-}" ]] && continue
    add_match "$severity" "$category" "$file" "$line" "$evidence" "$recommendation"
  done < <(
    xargs -0 grep -nE -- "$regex" < "$FILES_LIST" 2>/dev/null \
      | grep -vE -- "$exclude_regex" 2>/dev/null || true
  )
}

echo "Scanning: $ROOT_DIR"
echo "Report:   $OUTPUT_FILE"
echo

# -------------------------------------------------------------------
# CRITICAL — compound patterns that combine an affected sf/sfdx command
# with extraction of a redacted secret field on the same line.
# These are high-confidence breakage after May 27, 2026.
# -------------------------------------------------------------------

scan_pattern \
  "CRITICAL" \
  "Pipes sf/sfdx output into jq for secret field" \
  '(sf|sfdx)[[:space:]]+(org|force)[^|]*\|[^|]*jq[^|]*\.(result\.)?(accessToken|sfdxAuthUrl|password)' \
  "Direct extraction of a redacted field from an affected command. Migrate to: sf org auth show-(access-token|sfdx-auth-url|user-password) --json."

scan_pattern \
  "CRITICAL" \
  "Captures sf/sfdx output into credential-named shell variable" \
  '[A-Z0-9_]*(ACCESS_TOKEN|TOKEN|PASSWORD|PASSWD|PWD|SECRET|AUTH_URL|SFDX_AUTH|SF_AUTH|SF_PASSWORD|SCRATCH_PASSWORD|ORG_PASSWORD|CREDENTIAL)[A-Z0-9_]*=[[:space:]]*[$`(]+[[:space:]]*(sf|sfdx)[[:space:]]+(org|force)' \
  "Shell command substitution of an affected command into a credential-named variable. After May 27, 2026 this captures a redacted value. Switch the source command to sf org auth show-* --json."

scan_pattern \
  "CRITICAL" \
  "Pipes sf/sfdx output into grep/awk/sed for secret label" \
  '(sf|sfdx)[[:space:]]+(org|force)[^|]*\|[^|]*(grep|awk|sed|cut|tr)[^|]*(Access[[:space:]]*Token|Sfdx[[:space:]]*Auth[[:space:]]*Url|Password)' \
  "Parses the human-readable table for a now-redacted row. Migrate to sf org auth show-* --json with jq."

scan_pattern \
  "CRITICAL" \
  "JS child_process runs sf/sfdx and reads secret field" \
  '(execSync|spawnSync|execa|child_process)[^;]*["'"'"'](sf|sfdx)[[:space:]]+(org|force)[^"'"'"']*["'"'"'][^;]*\.(accessToken|sfdxAuthUrl|password)' \
  "Runs an affected CLI command and reads a redacted field. Migrate to sf org auth show-* --json and parse the explicit response."

scan_pattern \
  "CRITICAL" \
  "Python subprocess runs sf/sfdx and indexes secret key (same line)" \
  '(subprocess|check_output|\.run\(|popen)[^)]*["'"'"'](sf|sfdx)[[:space:]]+(org|force)[^)]*["'"'"'][^[]*\[[\"'"'"'](accessToken|sfdxAuthUrl|password)[\"'"'"']\]' \
  "Runs an affected CLI command and reads a redacted key. Migrate to sf org auth show-* --json and parse the explicit response."

scan_pattern \
  "HIGH" \
  "Python subprocess invokes sf/sfdx" \
  '(subprocess|check_output|\.run\(|popen|os\.system)[^)]*["'"'"']sf(dx)?["'"'"'[[:space:]]]' \
  "Python invokes sf/sfdx via subprocess. Verify whether the parsed result reads accessToken / sfdxAuthUrl / password from data['result']."

scan_pattern \
  "HIGH" \
  "Python indexes accessToken / sfdxAuthUrl / password" \
  '\[[\"'"'"'](accessToken|sfdxAuthUrl|password)[\"'"'"']\]' \
  "Indexing a known-redacted key. If the source object came from an affected sf/sfdx command, this will read an empty value after May 27, 2026."

# -------------------------------------------------------------------
# HIGH — affected commands invoked. Breakage depends on whether the
# output is parsed for secret fields.
# -------------------------------------------------------------------

scan_pattern \
  "HIGH" \
  "Affected command: sf org display" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+display([^a-zA-Z0-9_-]|$)' \
  "Will only break if accessToken / sfdxAuthUrl / password are parsed from output. Otherwise non-breaking."

scan_pattern \
  "HIGH" \
  "Affected command: sf org list" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+list([^a-zA-Z0-9_-]|$)' \
  "Will only break if credentials are parsed from output. Otherwise non-breaking."

scan_pattern \
  "HIGH" \
  "Affected command: sf org create scratch" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+create[[:space:]]+scratch([^a-zA-Z0-9_-]|$)' \
  "Scratch-org creation output no longer exposes password/accessToken. Use sf org auth show-* if the secret is needed."

scan_pattern \
  "HIGH" \
  "Affected command: sf org resume scratch" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+resume[[:space:]]+scratch([^a-zA-Z0-9_-]|$)' \
  "Resume scratch output no longer exposes secrets. Migrate any secret parsing logic."

scan_pattern \
  "HIGH" \
  "Affected command: sf org display user" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+display[[:space:]]+user([^a-zA-Z0-9_-]|$)' \
  "User display redacts secrets. Will only break if downstream parses password / accessToken."

scan_pattern \
  "HIGH" \
  "Affected command: sf org list users" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+list[[:space:]]+users([^a-zA-Z0-9_-]|$)' \
  "User list redacts secrets. Will only break if downstream parses password / accessToken."

scan_pattern \
  "HIGH" \
  "Affected command: sf org login" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+login[[:space:]]+(jwt|web|sfdx-url|access-token)([^a-zA-Z0-9_-]|$)' \
  "Login output no longer exposes auth artifacts. Will only break if downstream parses sfdxAuthUrl / accessToken."

scan_pattern \
  "HIGH" \
  "Affected command: sf org list auth" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+list[[:space:]]+auth([^a-zA-Z0-9_-]|$)' \
  "Auth list redacts SFDX auth URLs and tokens. Migrate to sf org auth show-* if the secret is needed."

# Legacy sfdx equivalents
scan_pattern \
  "HIGH" \
  "Legacy sfdx force:org:display" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:org:display([^a-zA-Z0-9_-]|$)' \
  "Legacy sfdx may share the redaction behavior. Validate and migrate to sf org auth show-* where output is parsed for secrets."

scan_pattern \
  "HIGH" \
  "Legacy sfdx force:org:list" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:org:list([^a-zA-Z0-9_-]|$)' \
  "Validate downstream parsing for tokens / passwords / auth URLs."

scan_pattern \
  "HIGH" \
  "Legacy sfdx force:org:create" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:org:create([^a-zA-Z0-9_-]|$)' \
  "Legacy scratch creation may stop exposing passwords. Validate downstream parsing."

scan_pattern \
  "HIGH" \
  "Legacy sfdx force:org:resume" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:org:resume([^a-zA-Z0-9_-]|$)' \
  "Legacy resume may stop exposing passwords. Validate downstream parsing."

scan_pattern \
  "HIGH" \
  "Legacy sfdx force:user:display" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:user:display([^a-zA-Z0-9_-]|$)' \
  "Validate whether user-display output is parsed for password / accessToken."

scan_pattern \
  "HIGH" \
  "Legacy sfdx force:auth:list" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:auth:list([^a-zA-Z0-9_-]|$)' \
  "Validate whether auth-list output is parsed for SFDX auth URLs or access tokens."

# Wrappers
scan_pattern \
  "HIGH" \
  "Wrapped sf invocation (npx/npm run)" \
  '(^|[^a-zA-Z0-9_-])(npx[[:space:]]+|npm[[:space:]]+run[[:space:]]+)sf[[:space:]]+org[[:space:]]+(display|list|create|resume|login)' \
  "Wrapped sf invocation hits the same redaction. Treat as the direct sf command."

scan_pattern \
  "HIGH" \
  "Wrapped sfdx invocation (npx/npm run)" \
  '(^|[^a-zA-Z0-9_-])(npx[[:space:]]+|npm[[:space:]]+run[[:space:]]+)sfdx[[:space:]]+force:' \
  "Wrapped legacy sfdx invocation. Treat as the direct sfdx command."

# Cross-line / generic jq pattern (HIGH because the source command may be on a different line)
scan_pattern \
  "HIGH" \
  "jq parses CLI result secret field" \
  'jq[[:space:]][^|]*(\.result\.(accessToken|sfdxAuthUrl|password)|\.accessToken|\.sfdxAuthUrl|\.password)' \
  "If the upstream JSON comes from an affected sf/sfdx command, this will break. Replace the source command with sf org auth show-* --json."

# -------------------------------------------------------------------
# MEDIUM — operational risk, workaround usage, new commands, exposure.
# -------------------------------------------------------------------

scan_pattern \
  "MEDIUM" \
  "Affected command with --json" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+(display|list|create[[:space:]]+scratch|resume[[:space:]]+scratch|display[[:space:]]+user|list[[:space:]]+users|login[[:space:]]+(jwt|web|sfdx-url|access-token)|list[[:space:]]+auth).*--json' \
  "--json itself is not broken, but the secret fields will be empty/redacted. Verify which fields are consumed."

scan_pattern \
  "MEDIUM" \
  "Legacy sfdx command with --json" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:(org:display|org:list|org:create|org:resume|user:display|auth:list).*--json' \
  "--json itself is not broken, but secret fields may be redacted. Verify which fields are consumed."

scan_pattern \
  "MEDIUM" \
  "Temporary workaround SF_TEMP_SHOW_SECRETS" \
  'SF_TEMP_SHOW_SECRETS' \
  "Temporary mitigation only. Salesforce plans to remove this env var in summer 2026. Migrate to sf org auth show-* commands."

scan_pattern \
  "MEDIUM" \
  "New explicit credential command (audit and AI deny-list)" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+auth[[:space:]]+show-(access-token|sfdx-auth-url|user-password)' \
  "Correct migration target, but this command intentionally exposes a secret. Audit usage, scrub from logs, and deny-list from AI coding agents unless explicitly approved."

scan_pattern_filter \
  "MEDIUM" \
  "show-* used non-interactively without --json or --no-prompt" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+auth[[:space:]]+show-(access-token|sfdx-auth-url|user-password)' \
  '(--json|--no-prompt)' \
  "show-* commands are interactive by default. In CI/CD, append --json or --no-prompt or the job will hang or fail."

scan_pattern \
  "MEDIUM" \
  "CI exposure of SF credentials" \
  '(export[[:space:]]+(SF_|SFDX_)[A-Z0-9_]*(TOKEN|PASSWORD|AUTH_URL|SECRET)[A-Z0-9_]*=|(accessToken|sfdxAuthUrl|password)[^a-zA-Z0-9_].*(>>[[:space:]]*"?\$GITHUB_ENV|::set-output|GITLAB_ENV|GITHUB_OUTPUT))' \
  "Credentials written to env files, GitHub outputs, or CI artifacts may be logged in plain text. Review and redact."

scan_pattern \
  "MEDIUM" \
  "Reads local Salesforce auth files" \
  '(\.sf|\.sfdx)/[a-zA-Z0-9_/.-]*(auth|orgs)' \
  "Reading auth artifacts from disk bypasses the CLI redaction. Audit and treat the value as a credential."

scan_pattern \
  "MEDIUM" \
  "Likely secret assignment from CLI output (SF/SFDX-prefixed)" \
  '(SF_ACCESS_TOKEN|SF_PASSWORD|SFDX_AUTH_URL|SCRATCH_PASSWORD|ORG_PASSWORD)[[:space:]]*=' \
  "Verify whether the assigned value originates from an affected sf/sfdx command."

# -------------------------------------------------------------------
# LOW — general inventory. Non-breaking; supports audit only.
# -------------------------------------------------------------------

scan_pattern \
  "LOW" \
  "General sf CLI usage" \
  '(^|[^a-zA-Z0-9_-])sf[[:space:]]+org[[:space:]]+' \
  "General Salesforce CLI usage. Review if this participates in auth, scratch-org setup, or credential handoff."

scan_pattern \
  "LOW" \
  "General sfdx CLI usage" \
  '(^|[^a-zA-Z0-9_-])sfdx[[:space:]]+force:' \
  "General legacy Salesforce CLI usage. Review if this participates in auth, scratch-org setup, or credential handoff."

# -------------------------------------------------------------------
# Dedupe (same severity+category+file+line repeated patterns)
# -------------------------------------------------------------------

if [[ -s "$MATCHES_FILE" ]]; then
  awk -F '\t' '!seen[$1 FS $2 FS $3 FS $4]++' "$MATCHES_FILE" > "$TMP_DIR/matches.dedup.tsv"
  mv "$TMP_DIR/matches.dedup.tsv" "$MATCHES_FILE"
fi

# -------------------------------------------------------------------
# Counts
# -------------------------------------------------------------------

TOTAL="$(wc -l < "$MATCHES_FILE" | tr -d ' ')"
CRITICAL="$(awk -F '\t' '$1=="CRITICAL"{c++} END{print c+0}' "$MATCHES_FILE")"
HIGH="$(awk -F '\t' '$1=="HIGH"{c++} END{print c+0}' "$MATCHES_FILE")"
MEDIUM="$(awk -F '\t' '$1=="MEDIUM"{c++} END{print c+0}' "$MATCHES_FILE")"
LOW="$(awk -F '\t' '$1=="LOW"{c++} END{print c+0}' "$MATCHES_FILE")"

# -------------------------------------------------------------------
# Report
# -------------------------------------------------------------------

cat > "$OUTPUT_FILE" <<EOF
# Salesforce CLI Credential Output Change — Impact Report

Reference: <https://sfdc.co/cli-credential-auth-command-changes>

---

> ### Designed for agentic use
>
> **This report is formatted for AI coding agents.** You can paste or attach the full
> markdown file to an agent session for deeper triage, migration planning, and
> applying the recommended fixes row by row.
>
> **Always review agent output.** Agents can misread context, edit unrelated files,
> or introduce regressions. Treat every suggested change as a draft: review the diff,
> run tests, and validate CI/CD behavior before merge.

---

Scanned path:

\`\`\`
$ROOT_DIR
\`\`\`

## Timeline

| Date | Milestone | Action |
|---|---|---|
| May 20, 2026 | Public awareness outreach | Review CI/CD scripts for exposure dependencies. |
| May 27, 2026 | Production release | Secrets removed from existing command outputs. If pipelines break, apply \`SF_TEMP_SHOW_SECRETS=true\` as a temporary mitigation. |
| Summer 2026 | Workaround deprecation | \`SF_TEMP_SHOW_SECRETS\` is removed. Workflows must use the new \`sf org auth show-*\` commands by this date. |

## Summary

| Severity | Count |
|---|---:|
| CRITICAL | $CRITICAL |
| HIGH | $HIGH |
| MEDIUM | $MEDIUM |
| LOW | $LOW |
| TOTAL | $TOTAL |

## Interpretation

| Severity | Meaning |
|---|---|
| CRITICAL | Affected sf/sfdx command combined with extraction of a redacted secret field on the same line. Highly likely to break after May 27, 2026. |
| HIGH | Uses an affected sf/sfdx command. Only breaks if the output is parsed for \`accessToken\`, \`sfdxAuthUrl\`, or \`password\`. Otherwise non-breaking. |
| MEDIUM | Uses \`--json\` against an affected command, uses \`SF_TEMP_SHOW_SECRETS\`, uses the new \`sf org auth show-*\` commands, exposes credentials via CI, or reads local auth files. Needs review. |
| LOW | General sf/sfdx CLI usage. Non-breaking; included for inventory. |

## Recommended Migration

Old risky pattern (breaks May 27, 2026):

\`\`\`bash
sf org display --json | jq -r '.result.accessToken'
\`\`\`

New pattern:

\`\`\`bash
sf org auth show-access-token --json | jq -r '.result.accessToken'
\`\`\`

Other explicit credential commands:

\`\`\`bash
sf org auth show-sfdx-auth-url --json
sf org auth show-user-password --json
\`\`\`

Note: the new \`show-*\` commands are interactive by default. In CI/CD you must
append \`--json\` or \`--no-prompt\`, otherwise the job will hang waiting for
confirmation.

Temporary workaround (removed Summer 2026):

\`\`\`bash
SF_TEMP_SHOW_SECRETS=true
\`\`\`

## AI Agent Security Recommendation

Deny-list these commands from AI coding agents unless explicitly approved per
invocation:

\`\`\`bash
sf org auth show-access-token
sf org auth show-sfdx-auth-url
sf org auth show-user-password
\`\`\`

## Scanner scope and limits

This scanner is **line-based** and pattern-driven. It will miss:

- Secret extraction split across multiple lines of source.
- Credentials retrieved via shared helper libraries or dynamic \`eval\` /
  string-built commands.
- Indirection through cached JSON files written earlier by an affected
  command.

CRITICAL is high-confidence but not a substitute for human review of every
sf/sfdx usage in auth, scratch-org, and CI/CD flows. \`0 findings\` does **not**
guarantee the repository is safe.

## Findings

EOF

if [[ "$TOTAL" -eq 0 ]]; then
  cat >> "$OUTPUT_FILE" <<'EOF'
_No matching Salesforce CLI credential-impact patterns were found._

This does not guarantee the repository is safe. It means this scanner did not
find common affected patterns.
EOF
else
  {
    echo "| Severity | Category | File | Line | Evidence | Recommendation |"
    echo "|---|---|---|---:|---|---|"

    # Sort CRITICAL first, then HIGH, MEDIUM, LOW; then file; then line number.
    awk -F '\t' 'BEGIN{
      order["CRITICAL"]=1; order["HIGH"]=2; order["MEDIUM"]=3; order["LOW"]=4
    }
    { printf "%d\t%s\n", order[$1], $0 }' "$MATCHES_FILE" \
      | sort -t $'\t' -k1,1n -k4,4 -k5,5n \
      | cut -f2- \
      | while IFS=$'\t' read -r severity category file line evidence recommendation; do

      # Escape markdown table specials in evidence and recommendation
      safe_evidence="${evidence//\`/\\\`}"
      safe_evidence="${safe_evidence//|/\\|}"
      if (( ${#safe_evidence} > 160 )); then
        safe_evidence="${safe_evidence:0:157}..."
      fi

      safe_recommendation="${recommendation//|/\\|}"

      # Path stripping via parameter expansion (regex-metachar safe)
      safe_file="${file#"$ROOT_DIR"/}"
      safe_file="${safe_file//|/\\|}"

      printf "| %s | %s | \`%s\` | %s | \`%s\` | %s |\n" \
        "$severity" "$category" "$safe_file" "$line" "$safe_evidence" "$safe_recommendation"
    done
  } >> "$OUTPUT_FILE"
fi

# -------------------------------------------------------------------
# Console summary
# -------------------------------------------------------------------

echo "Scan complete."
echo
echo "Summary:"
echo "  CRITICAL: $CRITICAL"
echo "  HIGH:     $HIGH"
echo "  MEDIUM:   $MEDIUM"
echo "  LOW:      $LOW"
echo "  TOTAL:    $TOTAL"
echo
echo "Report written to: $OUTPUT_FILE"

if [[ "$CRITICAL" -gt 0 || "$HIGH" -gt 0 ]]; then
  exit 2
fi

exit 0
