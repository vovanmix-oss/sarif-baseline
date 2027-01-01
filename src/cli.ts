#!/usr/bin/env node
import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { SarifLevel, SarifLog } from 'ci-report-kit';
import {
  compareSarifAgainstBaseline,
  createBaselineFromSarif,
  formatDifferentialMarkdown,
  upsertStickyPrComment,
  type BaselineDocument,
} from './baseline.js';

const RANK: Record<SarifLevel, number> = { none: 0, note: 1, warning: 2, error: 3 };
const VALID_LEVELS = new Set<string>(['none', 'note', 'warning', 'error']);
const VALID_FORMATS = new Set<string>(['markdown', 'json']);

function escapeGh(s: string): string {
  return s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export async function runCli(argv: readonly string[]): Promise<number> {
  const cmd = argv[0];
  if (!cmd || cmd === '-h' || cmd === '--help') {
    process.stdout.write(
      [
        'Usage:',
        '  sarif-baseline write <sarif> [-o .sarif-baseline.json] [--expires YYYY-MM-DD] [--justification <text>]',
        '  sarif-baseline check <head.sarif> [--baseline <.sarif-baseline.json>] [--base <base.sarif>] [--patch <pr.diff>] [--fail-on error|warning|note|none] [--format markdown|json] [--json] [-o <out>] [--annotations] [--pr-comment]',
      ].join('\n') + '\n',
    );
    return 0;
  }

  if (cmd === 'write') {
    const inPath = argv[1];
    if (!inPath || inPath.startsWith('-')) return 2;
    let outPath = '.sarif-baseline.json';
    let expiresAt: string | undefined;
    let justification: string | undefined;
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i]!;
      if (a === '-o' || a === '--output') {
        if (i + 1 >= argv.length) return 2;
        outPath = argv[++i]!;
      } else if (a === '--expires') {
        if (i + 1 >= argv.length) return 2;
        expiresAt = argv[++i]!;
      } else if (a === '--justification') {
        if (i + 1 >= argv.length) return 2;
        justification = argv[++i]!;
      } else {
        process.stderr.write(`Unknown flag for write: ${a}\n`);
        return 2;
      }
    }
    const log = JSON.parse(await readFile(inPath, 'utf8')) as SarifLog;
    const doc = createBaselineFromSarif(log, {
      ...(expiresAt ? { expiresAt } : {}),
      ...(justification ? { justification } : {}),
    });
    await mkdir(dirname(resolve(outPath)), { recursive: true });
    await writeFile(outPath, JSON.stringify(doc, null, 2) + '\n', 'utf8');
    return 0;
  }

  if (cmd === 'check') {
    const headPath = argv[1];
    if (!headPath || headPath.startsWith('-')) return 2;
    let basePath = '';
    let ledgerPath = '';
    let patchPath = '';
    let outPath = '';
    let failOn: SarifLevel = 'error';
    let format: 'markdown' | 'json' = 'markdown';
    let annotations = false;
    let prComment = false;

    for (let i = 2; i < argv.length; i++) {
      const a = argv[i]!;
      const nextVal = (): string | null => (i + 1 < argv.length ? argv[++i]! : null);
      if (a === '--base') {
        const v = nextVal(); if (!v) return 2; basePath = v;
      } else if (a === '--baseline') {
        const v = nextVal(); if (!v) return 2; ledgerPath = v;
      } else if (a === '--patch') {
        const v = nextVal(); if (!v) return 2; patchPath = v;
      } else if (a === '-o' || a === '--output') {
        const v = nextVal(); if (!v) return 2; outPath = v;
      } else if (a === '--fail-on') {
        const v = nextVal();
        if (!v || !VALID_LEVELS.has(v)) {
          process.stderr.write(`Invalid --fail-on value: ${v ?? ''}\n`);
          return 2;
        }
        failOn = v as SarifLevel;
      } else if (a === '--format') {
        const v = nextVal();
        if (!v || !VALID_FORMATS.has(v)) {
          process.stderr.write(`Invalid --format value: ${v ?? ''}\n`);
          return 2;
        }
        format = v as 'markdown' | 'json';
      } else if (a === '--json') {
        format = 'json';
      } else if (a === '--annotations') {
        annotations = true;
      } else if (a === '--pr-comment') {
        prComment = true;
      } else {
        process.stderr.write(`Unknown flag for check: ${a}\n`);
        return 2;
      }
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
    const rendered = format === 'json' ? JSON.stringify(rep, null, 2) + '\n' : md;

    if (outPath) {
      await mkdir(dirname(resolve(outPath)), { recursive: true });
      await writeFile(outPath, rendered, 'utf8');
    } else {
      process.stdout.write(rendered);
    }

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

function isMainModule(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(process.argv[1]));
  } catch {
    return false;
  }
}

if (isMainModule()) {
  runCli(process.argv.slice(2)).then(
    (c) => { process.exitCode = c; },
    (err) => {
      process.stderr.write(`sarif-baseline error: ${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 2;
    },
  );
}
