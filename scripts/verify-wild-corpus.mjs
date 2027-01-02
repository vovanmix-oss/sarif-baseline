import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  compareSarifAgainstBaseline,
  createBaselineFromSarif,
  formatDifferentialMarkdown,
  parseGitDiffDetails,
} from '../dist/index.js';

function mkLog(toolName, results, extraRun = {}) {
  return {
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            rules: [
              { id: 'R_ERR', defaultConfiguration: { level: 'error' } },
              { id: 'R_WARN', defaultConfiguration: { level: 'warning' } },
              { id: 'R_NOTE', defaultConfiguration: { level: 'note' } },
            ],
          },
        },
        results,
        ...extraRun,
      },
    ],
  };
}

function mkRes(ruleId, uri, startLine, msg, extra = {}) {
  return {
    ruleId,
    message: { text: msg },
    locations: uri
      ? [{ physicalLocation: { artifactLocation: { uri }, ...(startLine ? { region: { startLine } } : {}) } }]
      : [],
    ...extra,
  };
}

let passed = 0;
function checkScenario(name, fn) {
  fn();
  passed++;
}

// 1-6: Multi-run & multi-tool scenarios
checkScenario('multi-tool-same-ruleid-isolation', () => {
  const rep = compareSarifAgainstBaseline(mkLog('eslint', [mkRes('R_ERR', 'src/a.ts', 5, 'm')]), {
    baseLog: mkLog('semgrep', [mkRes('R_ERR', 'src/a.ts', 5, 'm')]),
  });
  assert.equal(rep.newFindings.length, 1);
  assert.equal(rep.fixedFindings.length, 1);
});

checkScenario('same-tool-multi-run-aggregation', () => {
  const twoRuns = {
    version: '2.1.0',
    runs: [
      mkLog('semgrep', [mkRes('R_ERR', 'src/a.ts', 5, 'm')]).runs[0],
      mkLog('semgrep', [mkRes('R_WARN', 'src/b.ts', 9, 'm2')]).runs[0],
    ],
  };
  const rep = compareSarifAgainstBaseline(twoRuns, { baselineDoc: createBaselineFromSarif(twoRuns) });
  assert.equal(rep.newFindings.length, 0);
  assert.equal(rep.unchangedFindings.length, 2);
});

checkScenario('empty-runs-array', () => {
  const rep = compareSarifAgainstBaseline({ version: '2.1.0', runs: [] }, { baseLog: { version: '2.1.0', runs: [] } });
  assert.equal(rep.newFindings.length, 0);
});

checkScenario('duplicate-1-vs-2-multiset', () => {
  const r = mkRes('R_ERR', 'src/a.ts', 10, 'dup', { partialFingerprints: { primaryLocationLineHash: 'h1' } });
  const rep = compareSarifAgainstBaseline(mkLog('t', [r, r]), { baseLog: mkLog('t', [r]) });
  assert.equal(rep.unchangedFindings.length, 1);
  assert.equal(rep.newFindings.length, 1);
});

checkScenario('duplicate-2-vs-1-fixed', () => {
  const r = mkRes('R_ERR', 'src/a.ts', 10, 'dup', { partialFingerprints: { primaryLocationLineHash: 'h1' } });
  const rep = compareSarifAgainstBaseline(mkLog('t', [r]), { baselineDoc: createBaselineFromSarif(mkLog('t', [r, r])) });
  assert.equal(rep.unchangedFindings.length, 1);
  assert.equal(rep.fixedFindings.length, 1);
});

checkScenario('duplicate-2-vs-2-reflexive', () => {
  const r = mkRes('R_ERR', 'src/a.ts', 10, 'dup', { partialFingerprints: { primaryLocationLineHash: 'h1' } });
  const doc = createBaselineFromSarif(mkLog('t', [r, r]));
  const rep = compareSarifAgainstBaseline(mkLog('t', [r, r]), { baselineDoc: doc });
  assert.equal(rep.newFindings.length, 0);
  assert.equal(rep.unchangedFindings.length, 2);
});

// 7-18: SARIF 2.1.0 schema edge cases
checkScenario('originalUriBaseIds-nested-chain', () => {
  const base = mkLog('t', [{ ruleId: 'R_ERR', message: { text: 'm' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'index.ts', uriBaseId: 'APP' }, region: { startLine: 4 } } }] }], {
    originalUriBaseIds: { ROOT: { uri: 'packages/' }, APP: { uri: 'core/src/', uriBaseId: 'ROOT' } },
  });
  const head = mkLog('t', [mkRes('R_ERR', 'packages/core/src/index.ts', 4, 'm')]);
  assert.equal(compareSarifAgainstBaseline(head, { baseLog: base }).unchangedFindings.length, 1);
});

checkScenario('suppressions-empty-array-is-active', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm', { suppressions: [] })]), {});
  assert.equal(rep.newFindings.length, 1);
});

checkScenario('suppressions-rejected-is-active', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm', { suppressions: [{ kind: 'external', status: 'rejected' }] })]), {});
  assert.equal(rep.newFindings.length, 1);
});

checkScenario('suppressions-underReview-is-active', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm', { suppressions: [{ kind: 'external', status: 'underReview' }] })]), {});
  assert.equal(rep.newFindings.length, 1);
});

checkScenario('suppressions-accepted-plus-rejected-is-suppressed', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm', { suppressions: [{ kind: 'inSource', status: 'accepted' }, { kind: 'external', status: 'rejected' }] })]), {});
  assert.equal(rep.suppressedFindings.length, 1);
});

checkScenario('suppressions-status-omitted-is-suppressed', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm', { suppressions: [{ kind: 'inSource' }] })]), {});
  assert.equal(rep.suppressedFindings.length, 1);
});

checkScenario('ruleIndex-only-level-inheritance', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [{ ruleIndex: 0, message: { text: 'err' } }]), {});
  assert.equal(rep.newFindings[0].ruleId, 'R_ERR');
  assert.equal(rep.newFindings[0].level, 'error');
});

checkScenario('ruleId-note-level-inheritance', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_NOTE', 'a.ts', 1, 'n')]), {});
  assert.equal(rep.newFindings[0].level, 'note');
});

checkScenario('message-id-fallback', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [{ ruleId: 'R_WARN', message: { id: 'default' } }]), {});
  assert.equal(rep.newFindings[0].message, 'default');
});

checkScenario('artifacts-index-resolution', () => {
  const log = mkLog('t', [{ ruleId: 'R_ERR', message: { text: 'm' }, locations: [{ physicalLocation: { artifactLocation: { index: 0 }, region: { startLine: 3 } } }] }], {
    artifacts: [{ location: { uri: 'src/from-artifacts.ts' } }],
  });
  assert.equal(compareSarifAgainstBaseline(log, {}).newFindings[0].uri, 'src/from-artifacts.ts');
});

checkScenario('locationless-finding', () => {
  const log = mkLog('t', [mkRes('R_ERR', '', 0, 'global config issue')]);
  assert.equal(compareSarifAgainstBaseline(log, { baseLog: log }).unchangedFindings.length, 1);
});

checkScenario('standalone-baselineState-unchanged-and-absent', () => {
  const log = mkLog('t', [
    mkRes('R_ERR', 'a.ts', 1, 'u', { baselineState: 'unchanged' }),
    mkRes('R_ERR', 'a.ts', 2, 'f', { baselineState: 'absent' }),
    mkRes('R_ERR', 'a.ts', 3, 'n', { baselineState: 'new' }),
  ]);
  const rep = compareSarifAgainstBaseline(log, {});
  assert.equal(rep.unchangedFindings.length, 1);
  assert.equal(rep.fixedFindings.length, 1);
  assert.equal(rep.newFindings.length, 1);
});

// 19-30: Git unified diff wild cases
checkScenario('diff-single-line-omitted-count', () => {
  const patch = '--- a/a.ts\n+++ b/a.ts\n@@ -1 +1,2 @@\n+first\n old1\n';
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 6, 'm')]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'a.ts', 5, 'm')]),
    unifiedDiff: patch,
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-u0-pure-insertion', () => {
  const patch = '--- a/a.ts\n+++ b/a.ts\n@@ -5,0 +6,4 @@\n+1\n+2\n+3\n+4\n';
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 14, 'm', { partialFingerprints: { primaryLocationLineHash: 'h2' } })]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'a.ts', 10, 'm', { partialFingerprints: { primaryLocationLineHash: 'h1' } })]),
    unifiedDiff: patch,
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-u0-pure-deletion', () => {
  const patch = '--- a/a.ts\n+++ b/a.ts\n@@ -3,2 +2,0 @@\n-del1\n-del2\n';
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 8, 'm', { partialFingerprints: { primaryLocationLineHash: 'h2' } })]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'a.ts', 10, 'm', { partialFingerprints: { primaryLocationLineHash: 'h1' } })]),
    unifiedDiff: patch,
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-deleted-triple-dash-inside-hunk', () => {
  const patch = '--- a/a.ts\n+++ b/a.ts\n@@ -1,3 +1,1 @@\n keep\n---- yaml frontmatter\n---- second\n';
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 8, 'm', { partialFingerprints: { primaryLocationLineHash: 'h2' } })]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'a.ts', 10, 'm', { partialFingerprints: { primaryLocationLineHash: 'h1' } })]),
    unifiedDiff: patch,
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-added-triple-plus-inside-hunk', () => {
  const patch = '--- a/a.ts\n+++ b/a.ts\n@@ -1,1 +1,3 @@\n keep\n++++ added marker\n++++ added marker 2\n';
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 12, 'm', { partialFingerprints: { primaryLocationLineHash: 'h2' } })]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'a.ts', 10, 'm', { partialFingerprints: { primaryLocationLineHash: 'h1' } })]),
    unifiedDiff: patch,
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-rename-from-to', () => {
  const patch = 'diff --git a/old.ts b/new.ts\nrename from old.ts\nrename to new.ts\n';
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'new.ts', 10, 'm')]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'old.ts', 10, 'm')]),
    unifiedDiff: patch,
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-dev-null-new-file', () => {
  const patch = '--- /dev/null\n+++ b/brand-new.ts\n@@ -0,0 +1,2 @@\n+line1\n+line2\n';
  assert.equal(parseGitDiffDetails(patch).addedLines.get('brand-new.ts').has(1), true);
});

checkScenario('diff-dev-null-deleted-file', () => {
  const patch = '--- a/removed.ts\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-l1\n-l2\n';
  assert.equal(parseGitDiffDetails(patch).lineMap.has('/dev/null'), false);
});

checkScenario('diff-c-escaped-utf8-quoted-filename', () => {
  const patch = '--- "a/src/caf\\303\\251.ts"\n+++ "b/src/caf\\303\\251.ts"\n@@ -1,1 +1,2 @@\n+add\n ctx\n';
  const d = parseGitDiffDetails(patch);
  assert.equal(d.lineMap.size, 1);
});

checkScenario('diff-windows-backslash-sarif-uri', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'src\\win\\app.ts', 4, 'm')]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'src/win/app.ts', 4, 'm')]),
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-crlf-and-no-newline-marker', () => {
  const patch = '--- a/a.ts\r\n+++ b/a.ts\r\n@@ -1,1 +1,2 @@\r\n+top\r\n end\r\n\\ No newline at end of file\r\n';
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 5, 'm')]), {
    baseLog: mkLog('t', [mkRes('R_ERR', 'a.ts', 4, 'm')]),
    unifiedDiff: patch,
  });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('diff-inserted-line-does-not-steal-shifted-base-line', () => {
  const patch = '--- a/a.ts\n+++ b/a.ts\n@@ -10,0 +11,3 @@\n+bad1\n+bad2\n+bad3\n';
  const base = mkLog('t', [mkRes('R_ERR', 'a.ts', 11, 'same msg', { partialFingerprints: { primaryLocationLineHash: 'orig-fp' } })]);
  const head = mkLog('t', [
    mkRes('R_ERR', 'a.ts', 12, 'same msg', { partialFingerprints: { primaryLocationLineHash: 'new-fp' } }),
    mkRes('R_ERR', 'a.ts', 14, 'same msg', { partialFingerprints: { primaryLocationLineHash: 'orig-fp' } }),
  ]);
  const rep = compareSarifAgainstBaseline(head, { baseLog: base, unifiedDiff: patch });
  assert.equal(rep.unchangedFindings.length, 1);
  assert.equal(rep.unchangedFindings[0].startLine, 14);
  assert.equal(rep.newFindings.length, 1);
  assert.equal(rep.newFindings[0].startLine, 12);
});

// 31-36: Waivers, Markdown sanitization, and bundled action/cli.mjs
checkScenario('waiver-unexpired-stays-unchanged', () => {
  const doc = createBaselineFromSarif(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm')]), { expiresAt: '2027-06-01' });
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm')]), { baselineDoc: doc, todayIso: '2027-01-01' });
  assert.equal(rep.unchangedFindings.length, 1);
  assert.equal(rep.expiredBaselineFindings.length, 0);
});

checkScenario('waiver-expired-resurfaces', () => {
  const doc = createBaselineFromSarif(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm')]), { expiresAt: '2026-12-31' });
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm')]), { baselineDoc: doc, todayIso: '2027-01-01' });
  assert.equal(rep.expiredBaselineFindings.length, 1);
});

checkScenario('waiver-on-exact-expiry-day-still-valid', () => {
  const doc = createBaselineFromSarif(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm')]), { expiresAt: '2027-01-01' });
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R_ERR', 'a.ts', 1, 'm')]), { baselineDoc: doc, todayIso: '2027-01-01' });
  assert.equal(rep.unchangedFindings.length, 1);
});

checkScenario('markdown-xss-and-table-pipe-sanitization', () => {
  const rep = compareSarifAgainstBaseline(mkLog('t', [mkRes('R|1', 'a|b.ts', 1, '<img src=x onerror=alert(1)> | `code`')]), {});
  const md = formatDifferentialMarkdown(rep);
  assert.equal(md.includes('<img'), false);
  assert.equal(md.includes('&lt;img'), true);
});

checkScenario('action-cli-mjs-write-and-check-e2e', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'sb-wild-'));
  try {
    const sarifFile = join(tmp, 'scan.sarif');
    const baseFile = join(tmp, '.sarif-baseline.json');
    writeFileSync(sarifFile, JSON.stringify(mkLog('semgrep', [mkRes('R_ERR', 'src/index.ts', 12, 'sql')])), 'utf8');
    execFileSync(process.execPath, [resolve('action/cli.mjs'), 'write', sarifFile, '-o', baseFile, '--expires', '2028-01-01']);
    const out = execFileSync(process.execPath, [resolve('action/cli.mjs'), 'check', sarifFile, '--baseline', baseFile, '--json'], {
      encoding: 'utf8',
    });
    const parsed = JSON.parse(out);
    assert.equal(parsed.newFindings.length, 0);
    assert.equal(parsed.unchangedFindings.length, 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

checkScenario('action-cli-mjs-structured-json-error-on-exit-2', () => {
  let code = 0;
  let stdout = '';
  try {
    execFileSync(process.execPath, [resolve('action/cli.mjs'), 'check', '/nonexistent/nope.sarif', '--json'], {
      encoding: 'utf8',
    });
  } catch (e) {
    code = e.status;
    stdout = e.stdout;
  }
  assert.equal(code, 2);
  assert.equal(JSON.parse(stdout).ok, false);
});

console.log(`Verified wild corpus: ${passed} OASIS SARIF 2.1.0 & unified git-diff baseline scenarios (multi-tool, multiset duplicates, -U0/quoted/renamed patches, waivers, XSS/injection escaping, and action/cli.mjs) passed 100%.`);
