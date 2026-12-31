# sarif-baseline

Zero-external-dependency **OASIS SARIF 2.1.0 baseline ledger and PR differential CI gate** built on [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit) — giving private GitHub repositories full pull-request code-scanning UX without paid GitHub Advanced Security licenses ([`github/codeql-action#2125`](https://github.com/github/codeql-action/issues/2125)) or supply-chain exposure to compromised third-party binary actions.

## Capabilities

- **Expiring Baseline Waivers (`.sarif-baseline.json`)**: Snapshot legacy findings (`sarif-baseline write results.sarif -o .sarif-baseline.json`) with optional `expiresAt` (`YYYY-MM-DD`) dates; once a waiver expires, it automatically resurfaces as an active `expiredBaseline` failure in CI.
- **Git-Patch Line-Shift Invariance**: Parses unified diffs (`@@ -old,cnt +new,cnt @@`) so moving existing code up or down in a PR never triggers false "new finding" alerts.
- **Sticky PR Comment & Inline Diff Annotations**: Emits `::error`/`::warning` workflow annotations *strictly on newly introduced findings* and upserts a single idempotent PR comment (`<!-- vovanmix-oss/sarif-baseline -->`).

## Usage

```bash
# Snapshot an initial baseline ledger
npx sarif-baseline write current.sarif -o .sarif-baseline.json

# Gate PRs strictly on NEW findings (plus expired waivers)
npx sarif-baseline check pr.sarif --baseline .sarif-baseline.json --patch pr.diff --fail-on error
```

## License

MIT
