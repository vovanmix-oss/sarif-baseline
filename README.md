# sarif-baseline

Lightweight **OASIS SARIF 2.1.0 baseline ledger and PR differential CI gate** built exclusively on [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) (zero third-party npm dependencies) — giving private GitHub repositories full pull-request code-scanning UX without paid GitHub Advanced Security licenses ([`github/codeql-action#2125`](https://github.com/github/codeql-action/issues/2125)).

## Capabilities

- **Expiring Multi-Tool Baseline Waivers (`.sarif-baseline.json`)**: Snapshot legacy findings (`sarif-baseline write results.sarif -o .sarif-baseline.json --expires 2027-06-01 --justification "Legacy module"`) preserving tool isolation and duplicate finding multiplicity; once a waiver expires, it automatically resurfaces as an `expiredBaseline` failure in CI.
- **Git-Patch Line-Shift & Rename Invariance**: Parses unified diffs (`@@ -old,cnt +new,cnt @@`, `-U0` pure insertions/deletions, C-escaped UTF-8 filenames, and `rename from`/`rename to`) so moving existing code or renaming files never triggers false "new finding" alerts.
- **Sticky PR Comment & Safe Inline Diff Annotations**: Emits percent-escaped `::error`/`::warning`/`::notice` workflow annotations strictly on newly introduced or expired findings and upserts a single origin-verified PR comment (`<!-- vovanmix-oss/sarif-baseline -->`).

## CLI Usage

```bash
# Snapshot an initial baseline ledger (optional --expires YYYY-MM-DD, --justification <text>, --json)
npx sarif-baseline write current.sarif -o .sarif-baseline.json

# Gate PRs strictly on NEW findings (plus expired waivers)
npx sarif-baseline check pr.sarif \
  --baseline .sarif-baseline.json \
  --base main.sarif \
  --patch pr.diff \
  --fail-on error \
  --format markdown \
  --annotations \
  --pr-comment
```

## Programmatic API (`sarif-baseline`)

- `createBaselineFromSarif(log, { expiresAt?, justification? }) => BaselineDocument`
- `compareSarifAgainstBaseline(headLog, { baseLog?, baselineDoc?, unifiedDiff?, todayIso? }) => DifferentialReport`
- `parseGitDiffLineMap(patchText)` & `parseGitDiffDetails(patchText)`
- `formatDifferentialMarkdown(report) => string`
- `upsertStickyPrComment({ repository, issueNumber, token, markdownBody, apiBaseUrl?, fetchImpl?, timeoutMs? })`

## License

MIT
