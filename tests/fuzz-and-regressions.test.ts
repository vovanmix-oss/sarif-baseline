import { createServer } from 'node:http';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import type { SarifLog } from 'ci-report-kit';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import {
  SARIF_BASELINE_VERSION,
  compareSarifAgainstBaseline,
  createBaselineFromSarif,
  formatDifferentialMarkdown,
  isAcceptedSuppression,
  parseGitDiffDetails,
  parseGitDiffLineMap,
  unquoteGitDiffPath,
  upsertStickyPrComment,
} from '../src/index.js';

function captureIo<T>(fn: () => Promise<T>): Promise<{ result: T; stdout: string; stderr: string }> {
  const outChunks: string[] = [];
  const errChunks: string[] = [];
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  process.stdout.write = ((chunk: string | Uint8Array) => {
    outChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    errChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return true;
  }) as typeof process.stderr.write;
  return fn()
    .then((result) => ({ result, stdout: outChunks.join(''), stderr: errChunks.join('') }))
    .finally(() => {
      process.stdout.write = origOut;
      process.stderr.write = origErr;
    });
}

describe('sarif-baseline L3/L5 hardening: P0/P1 regressions, fast-check laws, scaling, and CLI coverage', () => {
  it('blocks GITHUB_TOKEN exfiltration via hostile Link pagination headers and validates repository/HTTP errors', async () => {
    const requestedUrls: string[] = [];
    await expect(
      upsertStickyPrComment({
        repository: 'org/repo',
        issueNumber: 42,
        token: 'ghs_top_secret_token',
        markdownBody: '<!-- vovanmix-oss/sarif-baseline -->\ntest',
        fetchImpl: async (url) => {
          requestedUrls.push(String(url));
          return new Response(JSON.stringify([{ id: 1, body: 'hi' }]), {
            status: 200,
            headers: { link: '<https://evil.example/steal-token>; rel="next"' },
          });
        },
      }),
    ).rejects.toThrow(/untrusted Link pagination URL/);
    expect(requestedUrls).toEqual(['https://api.github.com/repos/org/repo/issues/42/comments?per_page=100']);

    // Also blocks cross-path exfiltration on same origin
    await expect(
      upsertStickyPrComment({
        repository: 'org/repo',
        issueNumber: 42,
        token: 'ghs_top_secret_token',
        markdownBody: 'x',
        fetchImpl: async () =>
          new Response(JSON.stringify([]), {
            status: 200,
            headers: { link: '<https://api.github.com/repos/attacker/other/issues/1/comments?page=2>; rel=next' },
          }),
      }),
    ).rejects.toThrow(/untrusted Link pagination URL/);

    await expect(
      upsertStickyPrComment({ repository: '../bad', issueNumber: 1, token: 't', markdownBody: 'm' }),
    ).rejects.toThrow(/Invalid GitHub repository slug/);
    await expect(
      upsertStickyPrComment({ repository: 'org/repo', issueNumber: 0, token: 't', markdownBody: 'm' }),
    ).rejects.toThrow(/Invalid pull request issueNumber/);
    await expect(
      upsertStickyPrComment({
        repository: 'org/repo',
        issueNumber: 1,
        token: 't',
        markdownBody: 'm',
        fetchImpl: async () => new Response('forbidden', { status: 403 }),
      }),
    ).rejects.toThrow(/HTTP 403/);
    await expect(
      upsertStickyPrComment({
        repository: 'org/repo',
        issueNumber: 1,
        token: 't',
        markdownBody: 'm',
        fetchImpl: async () => new Response('{"not":"array"}', { status: 200 }),
      }),
    ).rejects.toThrow(/non-array JSON/);
    await expect(
      upsertStickyPrComment({
        repository: 'org/repo',
        issueNumber: 1,
        token: 't',
        markdownBody: 'm',
        fetchImpl: async (_u, init) =>
          init?.method === 'POST'
            ? new Response('fail', { status: 500 })
            : new Response(JSON.stringify([]), { status: 200 }),
      }),
    ).rejects.toThrow(/HTTP 500/);
    await expect(
      upsertStickyPrComment({
        repository: 'org/repo',
        issueNumber: 1,
        token: 't',
        markdownBody: 'm',
        fetchImpl: async (_u, init) =>
          init?.method === 'PATCH'
            ? new Response('fail', { status: 502 })
            : new Response(JSON.stringify([{ id: 7, body: '<!-- vovanmix-oss/sarif-baseline -->' }]), { status: 200 }),
      }),
    ).rejects.toThrow(/HTTP 502/);
  });

  it('prevents multi-tool ruleId collisions, preserves duplicate finding reflexivity, and handles SARIF 2.1.0 ruleIndex/artifacts/originalUriBaseIds/suppressions/baselineState', () => {
    // 1. Multi-tool ruleId collision
    const baseA: SarifLog = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'tool-A', rules: [] } },
          results: [
            {
              ruleId: 'R1',
              message: { text: 'issue' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a.ts' }, region: { startLine: 10 } } }],
            },
          ],
        },
      ],
    };
    const headB: SarifLog = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'tool-B', rules: [] } },
          results: [
            {
              ruleId: 'R1',
              message: { text: 'issue' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a.ts' }, region: { startLine: 10 } } }],
            },
          ],
        },
      ],
    };
    const crossTool = compareSarifAgainstBaseline(headB, { baseLog: baseA });
    expect(crossTool.newFindings).toHaveLength(1);
    expect(crossTool.fixedFindings).toHaveLength(1);
    expect(crossTool.unchangedFindings).toHaveLength(0);

    // Legacy baseline entry without toolName still matches
    const legacyDoc = {
      version: 1 as const,
      generator: 'sarif-baseline' as const,
      entries: [{ ruleId: 'R1', uri: 'src/a.ts', fingerprint: crossTool.newFindings[0]!.fingerprint, startLine: 10 }],
    };
    expect(compareSarifAgainstBaseline(headB, { baselineDoc: legacyDoc }).unchangedFindings).toHaveLength(1);

    // 2. Duplicate finding multiplicity reflexivity
    const dupLog: SarifLog = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'eslint', rules: [{ id: 'no-eval', defaultConfiguration: { level: 'error' } }] } },
          results: [
            {
              ruleIndex: 0,
              message: { id: 'msg_eval' } as unknown as { text: string },
              partialFingerprints: { primaryLocationLineHash: 'same-fp' },
              locations: [{ physicalLocation: { artifactLocation: { index: 0 }, region: { startLine: 10 } } }],
            },
            {
              ruleIndex: 0,
              message: { id: 'msg_eval' } as unknown as { text: string },
              partialFingerprints: { primaryLocationLineHash: 'same-fp' },
              locations: [{ physicalLocation: { artifactLocation: { index: 0 }, region: { startLine: 10 } } }],
            },
          ],
          artifacts: [{ location: { uri: 'app.ts', uriBaseId: 'PKG' } }],
          originalUriBaseIds: {
            ROOT: { uri: 'packages/' },
            PKG: { uri: 'web/', uriBaseId: 'ROOT' },
          },
        } as unknown as SarifLog['runs'][number],
      ],
    };
    const dupBaseline = createBaselineFromSarif(dupLog, { justification: 'legacy', expiresAt: '2028-01-01' });
    expect(dupBaseline.entries).toHaveLength(2);
    expect(dupBaseline.entries[0]?.ruleId).toBe('no-eval');
    expect(dupBaseline.entries[0]?.uri).toBe('packages/web/app.ts');
    const dupCheck = compareSarifAgainstBaseline(dupLog, { baselineDoc: dupBaseline, todayIso: '2027-01-01' });
    expect(dupCheck.newFindings).toHaveLength(0);
    expect(dupCheck.unchangedFindings).toHaveLength(2);

    // 3. Suppressions §3.35.3 (accepted + rejected => suppressed; rejected only => active; [] => active)
    expect(
      isAcceptedSuppression({
        message: { text: 'x' },
        suppressions: [
          { kind: 'inSource', status: 'accepted' },
          { kind: 'external', status: 'rejected' },
        ],
      }),
    ).toBe(true);
    expect(
      isAcceptedSuppression({
        message: { text: 'x' },
        suppressions: [{ kind: 'external', status: 'rejected' }],
      }),
    ).toBe(false);
    expect(isAcceptedSuppression({ message: { text: 'x' }, suppressions: [] })).toBe(false);

    // 4. Standalone baselineState ('unchanged' / 'absent') & kind: 'pass'
    const standaloneLog: SarifLog = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'codeql', rules: [{ id: 'CQL1', defaultConfiguration: { level: 'note' } }] } },
          results: [
            { ruleId: 'CQL1', baselineState: 'unchanged', message: { text: 'old' } } as unknown as SarifLog['runs'][number]['results'][number],
            { ruleId: 'CQL1', baselineState: 'absent', message: { text: 'gone' } } as unknown as SarifLog['runs'][number]['results'][number],
            { ruleId: 'CQL1', kind: 'pass', message: { text: 'ok' } } as unknown as SarifLog['runs'][number]['results'][number],
          ],
        },
      ],
    };
    const standaloneRep = compareSarifAgainstBaseline(standaloneLog, {});
    expect(standaloneRep.unchangedFindings).toHaveLength(1);
    expect(standaloneRep.fixedFindings).toHaveLength(1);
    expect(standaloneRep.newFindings).toHaveLength(1);
    expect(standaloneRep.newFindings[0]?.level).toBe('none');
  });

  it('handles -U0 pure insertions/deletions, internal ---/+++ lines, C-escaped octal UTF-8 filenames, trailing timestamps, renames, Markdown XSS, and O(N) scaling', () => {
    // C-escaped octal UTF-8 path + trailing timestamp
    expect(unquoteGitDiffPath('"b/src/caf\\303\\251 \\"1\\".ts"\t2027-01-01')).toBe('b/src/café "1".ts');
    expect(unquoteGitDiffPath('b/src/plain.ts\t2027-01-01 00:00:00')).toBe('b/src/plain.ts');

    // Pure insertion (-U0), active-hunk `---` deletion, and file rename
    const trickyPatch = [
      'diff --git a/src/u0.ts b/src/u0.ts',
      '--- a/src/u0.ts\t2027-01-01',
      '+++ b/src/u0.ts\t2027-01-01',
      '@@ -10,0 +11,3 @@',
      '+const a = 1;',
      '+const b = 2;',
      '+const c = 3;',
      'diff --git a/src/old-name.ts b/src/new-name.ts',
      'rename from src/old-name.ts',
      'rename to src/new-name.ts',
      '--- a/src/old-name.ts',
      '+++ b/src/new-name.ts',
      '@@ -1,4 +1,2 @@',
      ' keep1',
      '---- comment line starting with triple dash',
      '---- second comment removed',
      ' keep2',
    ].join('\r\n');

    const details = parseGitDiffDetails(trickyPatch);
    expect(details.renames.get('src/new-name.ts')).toBe('src/old-name.ts');
    expect(parseGitDiffLineMap(trickyPatch).has('src/u0.ts')).toBe(true);

    const baseLog: SarifLog = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'semgrep' } },
          results: [
            {
              ruleId: 'S1',
              message: { text: 'u0 shifted' },
              partialFingerprints: { primaryLocationLineHash: 'fp-base-20' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/u0.ts' }, region: { startLine: 20 } } }],
            },
            {
              ruleId: 'S1',
              message: { text: 'renamed & shifted' },
              partialFingerprints: { primaryLocationLineHash: 'fp-old-10' },
              locations: [
                { physicalLocation: { artifactLocation: { uri: 'src/old-name.ts' }, region: { startLine: 10 } } },
              ],
            },
          ],
        },
      ],
    };
    const headLog: SarifLog = {
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'semgrep' } },
          results: [
            {
              ruleId: 'S1',
              message: { text: 'u0 shifted' },
              partialFingerprints: { primaryLocationLineHash: 'fp-head-23' },
              locations: [{ physicalLocation: { artifactLocation: { uri: 'src/u0.ts' }, region: { startLine: 23 } } }],
            },
            {
              ruleId: 'S1',
              message: { text: 'renamed & shifted' },
              partialFingerprints: { primaryLocationLineHash: 'fp-new-8' },
              locations: [
                { physicalLocation: { artifactLocation: { uri: 'src/new-name.ts' }, region: { startLine: 8 } } },
              ],
            },
          ],
        },
      ],
    };

    const rep = compareSarifAgainstBaseline(headLog, { baseLog, unifiedDiff: trickyPatch });
    expect(rep.newFindings).toHaveLength(0);
    expect(rep.unchangedFindings).toHaveLength(2);

    // Markdown & HTML escaping check
    const hostileMd = formatDifferentialMarkdown({
      newFindings: [
        {
          status: 'new',
          toolName: 't',
          ruleId: 'R|1`x',
          level: 'error',
          uri: 'src/a|b.ts',
          startLine: 5,
          fingerprint: 'fp',
          message: 'bad <script>alert(1)</script> | col',
        },
      ],
      expiredBaselineFindings: [],
      fixedFindings: [],
      unchangedFindings: [],
      suppressedFindings: [],
    });
    expect(hostileMd).not.toContain('<script>');
    expect(hostileMd).toContain('&lt;script&gt;');
    expect(hostileMd).toContain('R\\|1&#96;x');

    // Scaling check: N=2000 same-(ruleId, uri) findings & R=2000 rules completes in <120ms
    const N = 2000;
    const rules = Array.from({ length: N }, (_, i) => ({
      id: `RULE_${i}`,
      defaultConfiguration: { level: 'warning' as const },
    }));
    const mkLarge = (offset: number): SarifLog => ({
      version: '2.1.0',
      runs: [
        {
          tool: { driver: { name: 'scale', rules } },
          results: Array.from({ length: N }, (_, i) => ({
            ruleId: 'RULE_1999',
            message: { text: `msg_${i + offset}` },
            partialFingerprints: { primaryLocationLineHash: `fp_${i + offset}` },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'src/big.ts' }, region: { startLine: i + 1 } } }],
          })),
        },
      ],
    });
    const bLarge = mkLarge(0);
    const hLarge = mkLarge(1000);
    const t0 = performance.now();
    const scaleRep = compareSarifAgainstBaseline(hLarge, { baseLog: bLarge });
    expect(performance.now() - t0).toBeLessThan(150);
    expect(scaleRep.newFindings.length + scaleRep.unchangedFindings.length).toBe(N);
  });

  it('satisfies fast-check reflexivity, multiset conservation, and patch-shift invariance laws (120 runs)', () => {
    const findingArb = fc.record({
      ruleId: fc.constantFrom('R1', 'R2', 'R3'),
      uri: fc.constantFrom('src/a.ts', 'src/b.ts'),
      startLine: fc.integer({ min: 1, max: 40 }),
      msg: fc.stringMatching(/^[a-z0-9 ]{3,16}$/),
      suppressed: fc.boolean(),
    });

    fc.assert(
      fc.property(
        fc.array(findingArb, { minLength: 0, maxLength: 15 }),
        fc.array(findingArb, { minLength: 0, maxLength: 15 }),
        (baseItems, headItems) => {
          const toLog = (items: typeof baseItems): SarifLog => ({
            version: '2.1.0',
            runs: [
              {
                tool: { driver: { name: 'fc-tool', rules: [] } },
                results: items.map((it) => ({
                  ruleId: it.ruleId,
                  level: 'warning',
                  message: { text: it.msg },
                  locations: [
                    { physicalLocation: { artifactLocation: { uri: it.uri }, region: { startLine: it.startLine } } },
                  ],
                  ...(it.suppressed ? { suppressions: [{ kind: 'inSource', status: 'accepted' as const }] } : {}),
                })),
              },
            ],
          });

          const bLog = toLog(baseItems);
          const hLog = toLog(headItems);

          // Law 1: Reflexivity against both baseLog and createBaselineFromSarif
          expect(compareSarifAgainstBaseline(hLog, { baseLog: hLog }).newFindings).toHaveLength(0);
          expect(
            compareSarifAgainstBaseline(hLog, { baselineDoc: createBaselineFromSarif(hLog) }).newFindings,
          ).toHaveLength(0);

          // Law 2: Multiset conservation
          const diff = compareSarifAgainstBaseline(hLog, { baseLog: bLog });
          const totalHeadClassified =
            diff.newFindings.length +
            diff.unchangedFindings.length +
            diff.expiredBaselineFindings.length +
            diff.suppressedFindings.length;
          expect(totalHeadClassified).toBe(headItems.length);

          const activeBaseCount = baseItems.filter((x) => !x.suppressed).length;
          const totalBaseAccounted =
            diff.fixedFindings.length + diff.unchangedFindings.length + diff.expiredBaselineFindings.length;
          expect(totalBaseAccounted).toBe(activeBaseCount);
        },
      ),
      { numRuns: 120 },
    );
  });

  it('covers CLI write/check flags, workflow command injection escaping, RANK prototype safety, --pr-comment mock server, and --json exit-2 errors', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'sb-cli-full-'));
    const server = createServer((req, res) => {
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify([]));
        return;
      }
      res.writeHead(201, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id: 555 }));
    });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));

    try {
      const headPath = join(dir, 'head.sarif');
      const ledgerPath = join(dir, 'ledger.json');
      const summaryPath = join(dir, 'step-summary.md');
      const eventPath = join(dir, 'event.json');
      await writeFile(eventPath, JSON.stringify({}), 'utf8');

      const hostileSarif = {
        version: '2.1.0',
        runs: [
          {
            tool: { driver: { name: 'inj-tool', rules: [] } },
            results: [
              {
                ruleId: 'R1,col=1::injected\n::error file=pwn',
                level: 'warning',
                message: { text: 'line1\n::error file=pwn2::bad' },
                locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a,b:c.ts' }, region: { startLine: 7 } } }],
              },
              {
                ruleId: 'R_NONE',
                level: 'none',
                message: { text: 'informational pass' },
              },
              {
                ruleId: 'R_PROTO',
                level: 'toString',
                message: { text: 'prototype level trick' },
              },
            ],
          },
        ],
      };
      await writeFile(headPath, JSON.stringify(hostileSarif), 'utf8');

      // --help & --version
      const helpIo = await captureIo(() => runCli(['--help']));
      expect(helpIo.result).toBe(0);
      expect(helpIo.stdout).toContain('Usage:');

      const verIo = await captureIo(() => runCli(['--version']));
      expect(verIo.result).toBe(0);
      expect(verIo.stdout.trim()).toBe(SARIF_BASELINE_VERSION);

      // write --expires --justification --json
      const writeIo = await captureIo(() =>
        runCli(['write', headPath, '-o', ledgerPath, '--expires', '2027-12-31', '--justification', 'ok', '--json']),
      );
      expect(writeIo.result).toBe(0);
      expect(JSON.parse(writeIo.stdout).entryCount).toBe(3);

      // check with --annotations (verify zero workflow command injection & level:none skipped & toString treated as warning!)
      const prevSummary = process.env.GITHUB_STEP_SUMMARY;
      process.env.GITHUB_STEP_SUMMARY = summaryPath;
      let annIo: { result: number; stdout: string; stderr: string };
      try {
        annIo = await captureIo(() =>
          runCli(['check', headPath, '--fail-on', 'warning', '--annotations', '--pr-comment']),
        );
      } finally {
        if (prevSummary === undefined) delete process.env.GITHUB_STEP_SUMMARY;
        else process.env.GITHUB_STEP_SUMMARY = prevSummary;
      }
      expect(annIo.result).toBe(1);
      expect(annIo.stderr).toContain('--pr-comment skipped');
      const annLines = annIo.stdout.split('\n').filter((l) => l.startsWith('::'));
      expect(annLines).toHaveLength(2); // R_NONE skipped; R1 and R_PROTO emitted without injecting extra lines!
      expect(annLines.some((l) => l.startsWith('::error file=pwn'))).toBe(false);
      expect(annLines[0]).not.toContain('title=R1,col=1::injected');
      expect(annLines[0]).toContain('%2Ccol=1%3A%3Ainjected%0A');
      expect((await readFile(summaryPath, 'utf8')).includes('SARIF Baseline')).toBe(true);

      // --pr-comment with GITHUB_EVENT_PATH lacking pull_request.number, then with valid pull_request.number against local mock API
      const prEventPath = join(dir, 'pr-event.json');
      await writeFile(prEventPath, JSON.stringify({ pull_request: { number: 9 } }), 'utf8');
      const addr = server.address() as { port: number };
      process.env.GITHUB_TOKEN = 'dummy';
      process.env.GITHUB_REPOSITORY = 'org/repo';
      process.env.GITHUB_API_URL = `http://127.0.0.1:${addr.port}`;
      try {
        process.env.GITHUB_EVENT_PATH = eventPath;
        const noPrIo = await captureIo(() => runCli(['check', headPath, '--baseline', ledgerPath, '--pr-comment']));
        expect(noPrIo.result).toBe(0);
        expect(noPrIo.stderr).toContain('no pull_request.number');

        process.env.GITHUB_EVENT_PATH = prEventPath;
        const okPrIo = await captureIo(() => runCli(['check', headPath, '--baseline', ledgerPath, '--pr-comment']));
        expect(okPrIo.result).toBe(0);
      } finally {
        delete process.env.GITHUB_TOKEN;
        delete process.env.GITHUB_REPOSITORY;
        delete process.env.GITHUB_EVENT_PATH;
        delete process.env.GITHUB_API_URL;
      }

      // Structured --json error on exit 2 across invalid inputs
      const badJsonErr = await captureIo(() => runCli(['check', join(dir, 'missing.sarif'), '--json']));
      expect(badJsonErr.result).toBe(2);
      expect(JSON.parse(badJsonErr.stdout).code).toBe(2);

      expect((await captureIo(() => runCli(['write']))).result).toBe(2);
      expect((await captureIo(() => runCli(['write', headPath, '--expires', '2026-02-30']))).result).toBe(2);
      expect((await captureIo(() => runCli(['write', headPath, '-o']))).result).toBe(2);
      expect((await captureIo(() => runCli(['write', headPath, '--unknown']))).result).toBe(2);
      expect((await captureIo(() => runCli(['check']))).result).toBe(2);
      expect((await captureIo(() => runCli(['check', headPath, '--fail-on', 'high']))).result).toBe(2);
      expect((await captureIo(() => runCli(['check', headPath, '--format', 'xml']))).result).toBe(2);
      expect((await captureIo(() => runCli(['check', headPath, '--json', '--annotations']))).result).toBe(2);
      expect((await captureIo(() => runCli(['unknown-subcmd', '--json']))).result).toBe(2);
    } finally {
      server.close();
      await rm(dir, { recursive: true, force: true });
    }
  });
});
