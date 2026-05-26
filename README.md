# scan-sf-cli-credential-impact

Static scanner for repositories that use the Salesforce CLI. Starting **May 27, 2026**, `accessToken`, `sfdxAuthUrl`, and `password` are removed from standard `sf` / `sfdx` command output. This script finds code that is likely to break or needs review before that date.

Reference: [sfdc.co/cli-credential-auth-command-changes](https://sfdc.co/cli-credential-auth-command-changes)

> ### Designed for agentic use
>
> **Each scan produces a markdown report meant for AI coding agents.** Feed the report
> to an agent for deeper analysis, prioritized remediation, and applying the
> suggested migrations.
>
> **Always review agent output.** Agents can make mistakes — wrong file, incomplete
> fix, or unintended side effects. Review every diff, run tests, and validate
> pipelines before merge.

## Requirements

- Bash
- Standard Unix tools: `find`, `grep`, `xargs`, `awk`, `sort`, `sed`

## Usage

```bash
chmod +x scan-sf-cli-credential-impact.sh

# Scan current directory (writes sf-cli-credential-impact-report.md)
./scan-sf-cli-credential-impact.sh

# Scan a path and choose the report file
./scan-sf-cli-credential-impact.sh /path/to/repo ./reports/sf-cli-impact.md

# Help
./scan-sf-cli-credential-impact.sh --help
```

| Argument | Default | Description |
|----------|---------|-------------|
| `ROOT_DIR` | `.` | Directory to scan |
| `OUTPUT_FILE` | `sf-cli-credential-impact-report.md` | Markdown report path |

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | No CRITICAL or HIGH findings |
| `1` | Usage or environment error |
| `2` | At least one CRITICAL or HIGH finding (useful for CI gates) |

## Console output

After a scan finishes, the script prints a short summary to stdout:

```
Scanning: /path/to/my-app
Report:   sf-cli-credential-impact-report.md

Scan complete.

Summary:
  CRITICAL: 1
  HIGH:     4
  MEDIUM:   3
  LOW:      8
  TOTAL:    16

Report written to: sf-cli-credential-impact-report.md
```

Use exit code `2` in CI when you want the job to fail on CRITICAL or HIGH counts.

## Report structure

The markdown report is self-contained: an **agentic-use banner**, timeline, migration guidance, and findings in one file. Sections appear in this order:

| Section | Purpose |
|---------|---------|
| **Agentic use banner** | Reminder that the report is designed for AI agents, with a human-review caveat |
| **Scanned path** | Absolute path that was scanned |
| **Timeline** | May 20 / May 27 / Summer 2026 milestones from Salesforce |
| **Summary** | Counts by severity (CRITICAL, HIGH, MEDIUM, LOW, TOTAL) |
| **Interpretation** | What each severity level means for your repo |
| **Recommended Migration** | Before/after code examples and the `SF_TEMP_SHOW_SECRETS` workaround |
| **AI Agent Security Recommendation** | Commands to deny-list from coding agents |
| **Scanner scope and limits** | What the scanner cannot detect (cross-line parsing, helpers, cached JSON) |
| **Findings** | Sortable table of every match, or a “no patterns found” note |

Findings are sorted **CRITICAL → HIGH → MEDIUM → LOW**, then by file and line number.

### Findings table columns

| Column | Description |
|--------|-------------|
| **Severity** | CRITICAL, HIGH, MEDIUM, or LOW |
| **Category** | Pattern that matched (e.g. affected command name, jq pipe, workaround) |
| **File** | Path relative to the scanned root |
| **Line** | Line number in that file |
| **Evidence** | Matching source line (truncated if very long) |
| **Recommendation** | Suggested next step or migration hint |

The same line can appear more than once with different categories (e.g. both CRITICAL and HIGH when a command and a secret parse match together).

### Severity guide

| Severity | Meaning | Typical action |
|----------|---------|----------------|
| **CRITICAL** | Affected `sf`/`sfdx` command **and** secret extraction on the **same line** | Fix before May 27 — likely pipeline breakage |
| **HIGH** | Affected command used; parsing not confirmed on that line | Open the file; break only if `accessToken`, `sfdxAuthUrl`, or `password` is consumed |
| **MEDIUM** | `--json` on affected commands, `SF_TEMP_SHOW_SECRETS`, new `show-*` commands, CI credential export, local auth file reads | Review and plan migration or hardening |
| **LOW** | General `sf org` / `sfdx force:` usage | Inventory only — not a breakage signal by itself |

**Important:** CRITICAL is high-confidence, not a substitute for reviewing every HIGH row. Zero findings does **not** guarantee the repository is safe.

## Report example (illustrative)

The following uses **fictional** paths and counts. Your report will reflect your repository.

```markdown
# Salesforce CLI Credential Output Change — Impact Report

Reference: <https://sfdc.co/cli-credential-auth-command-changes>

---

> ### Designed for agentic use
>
> **This report is formatted for AI coding agents.** Paste or attach the full markdown
> file to an agent session for deeper triage and applying recommended fixes.
>
> **Always review agent output.** Agents can make mistakes — review diffs, run tests,
> and validate CI/CD before merge.

---

Scanned path:

```
/path/to/acme-sf-automation
```

## Summary

| Severity | Count |
|---|---:|
| CRITICAL | 1 |
| HIGH | 4 |
| MEDIUM | 3 |
| LOW | 8 |
| TOTAL | 16 |

## Recommended Migration

Old risky pattern (breaks May 27, 2026):

```bash
sf org display --json | jq -r '.result.accessToken'
```

New pattern:

```bash
sf org auth show-access-token --json | jq -r '.result.accessToken'
```

## Findings

| Severity | Category | File | Line | Evidence | Recommendation |
|---|---|---|---:|---|---|
| CRITICAL | Pipes sf/sfdx output into jq for secret field | `ci/setup-scratch.sh` | 18 | `sf org display --json \| jq -r '.result.accessToken'` | Migrate to sf org auth show-access-token --json. |
| HIGH | Affected command: sf org display | `ci/setup-scratch.sh` | 18 | `sf org display --json \| jq -r '.result.accessToken'` | Will only break if accessToken / sfdxAuthUrl / password are parsed from output. |
| HIGH | Affected command: sf org create scratch | `scripts/create-org.sh` | 5 | `sf org create scratch -f config/project-scratch-def.json` | Scratch output no longer exposes password/accessToken if parsed downstream. |
| MEDIUM | Temporary workaround SF_TEMP_SHOW_SECRETS | `.github/workflows/deploy.yml` | 12 | `SF_TEMP_SHOW_SECRETS: true` | Temporary only; removed summer 2026. Migrate to sf org auth show-* commands. |
| MEDIUM | New explicit credential command (audit and AI deny-list) | `tools/export-auth.sh` | 3 | `sf org auth show-sfdx-auth-url --json` | Audit usage; deny-list from AI agents unless approved. |
| LOW | General sf CLI usage | `Makefile` | 42 | `sf org list --json` | Review if part of auth or credential handoff. |
```

When nothing matches, the **Findings** section contains a short note instead of a table.

## How to triage results

1. **CRITICAL rows first** — same-line command + secret extraction; update to `sf org auth show-* --json` (or stop parsing secrets from standard commands).
2. **HIGH rows** — confirm whether the line (or nearby code) reads `accessToken`, `sfdxAuthUrl`, or `password`. Docs and examples that only run `sf org login web` are often safe.
3. **MEDIUM rows** — track workarounds (`SF_TEMP_SHOW_SECRETS`), new explicit commands, and CI patterns that write credentials to env or logs.
4. **LOW rows** — optional inventory; deprioritize unless the file is part of auth or scratch-org automation.

Treat the report as **sensitive**: evidence columns may quote lines that reference credentials or auth flows.
