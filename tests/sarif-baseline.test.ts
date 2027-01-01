import assert from 'node:assert/strict';
import test from 'node:test';
import { SarifBuilder } from 'ci-report-kit';
import {
  STICKY_COMMENT_MARKER,
  compareSarifAgainstBaseline,
  createBaselineFromSarif,
  formatDifferentialMarkdown,
  upsertStickyPrComment,
} from '../src/index.js';

test('line-shift-invariant git patch diffing, expiring baseline waivers, and sticky PR comment upsert', async () => {
  const bBase = new SarifBuilder({ toolName: 'semgrep', toolVersion: '1.0.0' });
  bBase.addRule({ id: 'SEC01', defaultConfiguration: { level: 'error' } });
  bBase.addFinding({
    ruleId: 'SEC01',
    message: 'Legacy SQL concat',
    file: 'src/db.ts',
    startLine: 20,
    lineContentForFingerprint: 'db.query("SELECT " + id)',
  });
  bBase.addFinding({
    ruleId: 'SEC01',
    message: 'Temporary waiver finding',
    file: 'src/legacy.ts',
    startLine: 8,
    lineContentForFingerprint: 'execSync(cmd)',
  });

  // Create baseline with an already-expired waiver on src/legacy.ts
  const ledger = createBaselineFromSarif(bBase.build());
  ledger.entries[1]!.expiresAt = '2026-10-01'; // expired before 2026-12-31!

  // Head shifts src/db.ts finding down 5 lines (20 -> 25), keeps src/legacy.ts, and adds one brand-new finding at line 3
  const bHead = new SarifBuilder({ toolName: 'semgrep', toolVersion: '1.0.0' });
  bHead.addRule({ id: 'SEC01', defaultConfiguration: { level: 'error' } });
  bHead.addFinding({
    ruleId: 'SEC01',
    message: 'Brand new command injection',
    file: 'src/db.ts',
    startLine: 3,
    lineContentForFingerprint: 'exec(req.query.x)',
  });
  bHead.addFinding({
    ruleId: 'SEC01',
    message: 'Legacy SQL concat',
    file: 'src/db.ts',
    startLine: 25,
    lineContentForFingerprint: 'db.query("SELECT " + id)',
  });
  bHead.addFinding({
    ruleId: 'SEC01',
    message: 'Temporary waiver finding',
    file: 'src/legacy.ts',
    startLine: 8,
    lineContentForFingerprint: 'execSync(cmd)',
  });

  const patch = [
    '--- a/src/db.ts',
    '+++ b/src/db.ts',
    '@@ -1,2 +1,7 @@',
    ' import { db } from "./pool";',
    '+import { exec } from "child_process";',
    '+exec(req.query.x);',
    '+// extra 1',
    '+// extra 2',
    '+// extra 3',
    ' export function run(id: string) {',
  ].join('\n');

  const rep = compareSarifAgainstBaseline(bHead.build(), {
    baselineDoc: ledger,
    unifiedDiff: patch,
    todayIso: '2026-12-31',
  });

  assert.equal(rep.unchangedFindings.length, 1);
  assert.equal(rep.unchangedFindings[0]?.uri, 'src/db.ts');
  assert.equal(rep.newFindings.length, 1);
  assert.equal(rep.newFindings[0]?.startLine, 3);
  assert.equal(rep.expiredBaselineFindings.length, 1);
  assert.equal(rep.expiredBaselineFindings[0]?.expiredOn, '2026-10-01');

  const md = formatDifferentialMarkdown(rep);
  assert.ok(md.includes(STICKY_COMMENT_MARKER));
  assert.ok(md.includes('EXPIRED (2026-10-01)'));

  // Test sticky PR comment upsert (first call POSTs, second call PATCHes existing comment ID 777)
  const storedComments: { id: number; body: string }[] = [];
  const mockFetch: typeof globalThis.fetch = async (url, init) => {
    const u = String(url);
    const method = init?.method ?? 'GET';
    if (method === 'GET') {
      return new Response(JSON.stringify(storedComments), { status: 200 });
    }
    if (method === 'POST') {
      const parsed = JSON.parse(String(init?.body)) as { body: string };
      storedComments.push({ id: 777, body: parsed.body });
      return new Response(JSON.stringify({ id: 777 }), { status: 201 });
    }
    if (method === 'PATCH' && u.endsWith('/777')) {
      const parsed = JSON.parse(String(init?.body)) as { body: string };
      storedComments[0]!.body = parsed.body;
      return new Response(JSON.stringify({ id: 777 }), { status: 200 });
    }
    return new Response('err', { status: 500 });
  };

  const c1 = await upsertStickyPrComment({
    repository: 'vovanmix-oss/demo',
    issueNumber: 12,
    token: 'ghs_dummy',
    markdownBody: md,
    fetchImpl: mockFetch,
  });
  assert.deepEqual(c1, { action: 'created', commentId: 777 });

  const c2 = await upsertStickyPrComment({
    repository: 'vovanmix-oss/demo',
    issueNumber: 12,
    token: 'ghs_dummy',
    markdownBody: md + '\nUpdated!',
    fetchImpl: mockFetch,
  });
  assert.deepEqual(c2, { action: 'updated', commentId: 777 });
  assert.equal(storedComments.length, 1);
});

import { mkdtemp, rm, writeFile as writeFileFs } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runCli } from '../src/cli.js';

test('runCli supports --json output, rejects unknown flags with exit code 2, and returns 1 on new error findings', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sarif-cli-'));
  try {
    const sarifPath = join(dir, 'head.sarif');
    const outJson = join(dir, 'report.json');
    await writeFileFs(
      sarifPath,
      JSON.stringify({
        version: '2.1.0',
        runs: [{
          tool: { driver: { name: 'test-scanner', rules: [] } },
          results: [{ ruleId: 'SEC01', level: 'error', message: { text: 'Hardcoded secret' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a.ts' }, region: { startLine: 10 } } }] }],
        }],
      }),
      'utf8',
    );

    assert.equal(await runCli(['check', sarifPath, '--bogus-flag']), 2);
    const code = await runCli(['check', sarifPath, '--json', '-o', outJson]);
    assert.equal(code, 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
