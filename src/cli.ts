#!/usr/bin/env node
import { appendFile, readFile, writeFile } from 'node:fs/promises';
import type { SarifLevel, SarifLog } from 'ci-report-kit';
import {
  compareSarifAgainstBaseline,
  createBaselineFromSarif,
  formatDifferentialMarkdown,
  upsertStickyPrComment,
  type BaselineDocument,
} from './baseline.js';

const RANK: Record<SarifLevel, number> = { none: 0, note: 1, warning: 2, error: 3 };

function escapeGh(s: string): string {
  return s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const cmd = argv[0];
  if (!cmd || cmd === '-h' || cmd === '--help') {
    process.stdout.write(
      'Usage:\n  sarif-baseline write <sarif> -o <.sarif-baseline.json> [--expires YYYY-MM-DD]\n  sarif-baseline check <head.sarif> [--baseline <.sarif-baseline.json>] [--base <base.sarif>] [--patch <pr.diff>] [--fail-on error|warning|note|none] [--annotations]\n',
    );
    return 0;
  }

  if (cmd === 'write') {
    const inPath = argv[1];
    if (!inPath) return 2;
    let outPath = '.sarif-baseline.json';
    let expiresAt: string | undefined;
    for (let i = 2; i < argv.length; i++) {
      if (argv[i] === '-o' || argv[i] === '--output') outPath = argv[++i] ?? outPath;
      else if (argv[i] === '--expires') expiresAt = argv[++i];
    }
    const log = JSON.parse(await readFile(inPath, 'utf8')) as SarifLog;
    const doc = createBaselineFromSarif(log, { ...(expiresAt ? { expiresAt } : {}) });
    await writeFile(outPath, JSON.stringify(doc, null, 2) + '\n', 'utf8');
    return 0;
  }

  if (cmd === 'check') {
    const headPath = argv[1];
    if (!headPath) return 2;
    let basePath = '';
    let ledgerPath = '';
    let patchPath = '';
    let failOn: SarifLevel = 'error';
    let annotations = false;
    let prComment = false;

    for (let i = 2; i < argv.length; i++) {
      const a = argv[i]!;
      if (a === '--base') basePath = argv[++i] ?? '';
      else if (a === '--baseline') ledgerPath = argv[++i] ?? '';
      else if (a === '--patch') patchPath = argv[++i] ?? '';
      else if (a === '--fail-on') failOn = (argv[++i] as SarifLevel) ?? 'error';
      else if (a === '--annotations') annotations = true;
      else if (a === '--pr-comment') prComment = true;
    }

    const headLog = JSON.parse(await readFile(headPath, 'utf8')) as SarifLog;
    const baseLog = basePath ? (JSON.parse(await readFile(basePath, 'utf8')) as SarifLog) : undefined;
    const baselineDoc = ledgerPath ? (JSON.parse(await readFile(ledgerPath, 'utf8')) as BaselineDocument) : undefined;
    const unifiedDiff = patchPath ? await readFile(patchPath, 'utf8') : undefined;

    const rep = compareSarifAgainstBaseline(headLog, {
      ...(baseLog ? { baseLog } : {}),
      ...(baselineDoc ? { baselineDoc } : {}),
      ...(unifiedDiff ? { unifiedDiff } : {}),
    });

    const md = formatDifferentialMarkdown(rep);
    process.stdout.write(md);

    if (process.env.GITHUB_STEP_SUMMARY) {
      await appendFile(process.env.GITHUB_STEP_SUMMARY, md, 'utf8');
    }

    const actionable = [...rep.newFindings, ...rep.expiredBaselineFindings];
    if (annotations) {
      for (const f of actionable) {
        const ghCmd = f.level === 'error' ? 'error' : f.level === 'warning' ? 'warning' : 'notice';
        const loc = f.uri ? ` file=${f.uri}${f.startLine > 0 ? `,line=${f.startLine}` : ''},title=${f.ruleId}` : ` title=${f.ruleId}`;
        process.stdout.write(`::${ghCmd}${loc}::${escapeGh(f.message)}\n`);
      }
    }

    if (prComment && process.env.GITHUB_TOKEN && process.env.GITHUB_REPOSITORY && process.env.GITHUB_EVENT_PATH) {
      const ev = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, 'utf8')) as {
        pull_request?: { number?: number };
      };
      if (ev.pull_request?.number) {
        await upsertStickyPrComment({
          repository: process.env.GITHUB_REPOSITORY,
          issueNumber: ev.pull_request.number,
          token: process.env.GITHUB_TOKEN,
          markdownBody: md,
        });
      }
    }

    if (failOn !== 'none') {
      const minRank = RANK[failOn] ?? 3;
      if (actionable.some((f) => (RANK[f.level] ?? 2) >= minRank)) {
        return 1;
      }
    }
    return 0;
  }

  return 2;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runCli(process.argv.slice(2)).then((c) => {
    process.exitCode = c;
  });
}
