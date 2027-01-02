#!/usr/bin/env node
import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { SarifLevel, SarifLog } from 'ci-report-kit';
import {
  SARIF_BASELINE_VERSION,
  compareSarifAgainstBaseline,
  createBaselineFromSarif,
  formatDifferentialMarkdown,
  upsertStickyPrComment,
  type BaselineDocument,
} from './baseline.js';

const RANK: Record<SarifLevel, number> = { none: 0, note: 1, warning: 2, error: 3 };
const VALID_LEVELS = new Set<string>(['none', 'note', 'warning', 'error']);
const VALID_FORMATS = new Set<string>(['markdown', 'json']);
const ISO_DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

export function escapeGhData(s: string): string {
  return s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

export function escapeGhProp(s: string): string {
  return escapeGhData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');
}

function isValidIsoDateOnly(val: string): boolean {
  const m = ISO_DATE_ONLY_RE.exec(val);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}

function normalizeArgv(raw: readonly string[]): string[] {
  const out: string[] = [];
  for (const tok of raw) {
    if (tok.startsWith('-') && tok !== '--' && tok.includes('=')) {
      const eq = tok.indexOf('=');
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}

function lookupLevelRank(level: string, fallback: number): number {
  return Object.hasOwn(RANK, level) ? RANK[level as SarifLevel] : fallback;
}

function assertValidSarifLogShape(val: unknown, label: string): asserts val is SarifLog {
  if (!val || typeof val !== 'object' || Array.isArray(val) || !Array.isArray((val as { runs?: unknown }).runs)) {
    throw new Error(`${label} must be a valid SARIF 2.1.0 object with a "runs" array`);
  }
}

function assertValidBaselineDocShape(val: unknown, label: string): asserts val is BaselineDocument {
  if (
    !val ||
    typeof val !== 'object' ||
    Array.isArray(val) ||
    !Array.isArray((val as { entries?: unknown }).entries)
  ) {
    throw new Error(`${label} must be a valid sarif-baseline ledger object with an "entries" array`);
  }
}

export async function runCli(rawArgv: readonly string[]): Promise<number> {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${SARIF_BASELINE_VERSION}\n`);
    return 0;
  }

  const cmd = argv[0];
  if (!cmd || cmd === '-h' || cmd === '--help') {
    process.stdout.write(
      [
        'Usage:',
        '  sarif-baseline write <sarif> [-o .sarif-baseline.json] [--expires YYYY-MM-DD] [--justification <text>] [--json]',
        '  sarif-baseline check <head.sarif> [--baseline <.sarif-baseline.json>] [--base <base.sarif>] [--patch <pr.diff>] [--fail-on error|warning|note|none] [--format markdown|json] [--json] [-o <out>] [--annotations] [--pr-comment]',
        '  sarif-baseline --version',
      ].join('\n') + '\n',
    );
    return 0;
  }

  const wantsJson =
    argv.includes('--json') ||
    argv.some((tok, idx) => tok === '--format' && argv[idx + 1] === 'json');

  const emitError = (msg: string): number => {
    if (wantsJson) {
      process.stdout.write(JSON.stringify({ ok: false, error: msg, code: 2 }, null, 2) + '\n');
    } else {
      process.stderr.write(`sarif-baseline error: ${msg}\n`);
    }
    return 2;
  };

  try {
    if (cmd === 'write') {
      const inPath = argv[1];
      if (!inPath || inPath.startsWith('-')) {
        return emitError('write requires an input <sarif> file path');
      }
      let outPath = '.sarif-baseline.json';
      let expiresAt: string | undefined;
      let justification: string | undefined;
      let asJson = false;

      for (let i = 2; i < argv.length; i++) {
        const a = argv[i]!;
        const reqNext = (flagName: string): string => {
          if (i + 1 >= argv.length || !argv[i + 1] || argv[i + 1]!.startsWith('-')) {
            throw new Error(`Flag ${flagName} requires a value`);
          }
          return argv[++i]!;
        };
        if (a === '-o' || a === '--output') {
          outPath = reqNext(a);
        } else if (a === '--expires') {
          const v = reqNext(a);
          if (!isValidIsoDateOnly(v)) {
            throw new Error(`Invalid --expires date "${v}"; expected valid calendar YYYY-MM-DD`);
          }
          expiresAt = v;
        } else if (a === '--justification') {
          justification = reqNext(a);
        } else if (a === '--json') {
          asJson = true;
        } else {
          throw new Error(`Unknown flag for write: ${a}`);
        }
      }

      const rawLog: unknown = JSON.parse(await readFile(inPath, 'utf8'));
      assertValidSarifLogShape(rawLog, inPath);
      const doc = createBaselineFromSarif(rawLog, {
        ...(expiresAt ? { expiresAt } : {}),
        ...(justification ? { justification } : {}),
      });
      await mkdir(dirname(resolve(outPath)), { recursive: true });
      await writeFile(outPath, JSON.stringify(doc, null, 2) + '\n', 'utf8');
      if (asJson) {
        process.stdout.write(
          JSON.stringify({ ok: true, outputPath: outPath, entryCount: doc.entries.length }, null, 2) + '\n',
        );
      }
      return 0;
    }

    if (cmd === 'check') {
      const headPath = argv[1];
      if (!headPath || headPath.startsWith('-')) {
        return emitError('check requires an input <head.sarif> file path');
      }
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
        const reqNext = (flagName: string): string => {
          if (i + 1 >= argv.length || !argv[i + 1] || argv[i + 1]!.startsWith('-')) {
            throw new Error(`Flag ${flagName} requires a value`);
          }
          return argv[++i]!;
        };
        if (a === '--base') {
          basePath = reqNext(a);
        } else if (a === '--baseline') {
          ledgerPath = reqNext(a);
        } else if (a === '--patch') {
          patchPath = reqNext(a);
        } else if (a === '-o' || a === '--output') {
          outPath = reqNext(a);
        } else if (a === '--fail-on') {
          const v = reqNext(a);
          if (!VALID_LEVELS.has(v)) {
            throw new Error(`Invalid --fail-on value: ${v}`);
          }
          failOn = v as SarifLevel;
        } else if (a === '--format') {
          const v = reqNext(a);
          if (!VALID_FORMATS.has(v)) {
            throw new Error(`Invalid --format value: ${v}`);
          }
          format = v as 'markdown' | 'json';
        } else if (a === '--json') {
          format = 'json';
        } else if (a === '--annotations') {
          annotations = true;
        } else if (a === '--pr-comment') {
          prComment = true;
        } else {
          throw new Error(`Unknown flag for check: ${a}`);
        }
      }

      if (annotations && format === 'json' && !outPath) {
        throw new Error('--annotations with --json requires -o <out> so stdout remains pure JSON');
      }

      const rawHead: unknown = JSON.parse(await readFile(headPath, 'utf8'));
      assertValidSarifLogShape(rawHead, headPath);

      let baseLog: SarifLog | undefined;
      if (basePath) {
        const rawBase: unknown = JSON.parse(await readFile(basePath, 'utf8'));
        assertValidSarifLogShape(rawBase, basePath);
        baseLog = rawBase;
      }

      let baselineDoc: BaselineDocument | undefined;
      if (ledgerPath) {
        const rawLedger: unknown = JSON.parse(await readFile(ledgerPath, 'utf8'));
        assertValidBaselineDocShape(rawLedger, ledgerPath);
        baselineDoc = rawLedger;
      }

      const unifiedDiff = patchPath ? await readFile(patchPath, 'utf8') : undefined;

      const rep = compareSarifAgainstBaseline(rawHead, {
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
        try {
          await appendFile(process.env.GITHUB_STEP_SUMMARY, md, 'utf8');
        } catch {
          // Ignore unwritable GITHUB_STEP_SUMMARY path so CI check verdict is preserved
        }
      }

      const actionable = [...rep.newFindings, ...rep.expiredBaselineFindings];
      if (annotations) {
        for (const f of actionable) {
          if (f.level === 'none') continue;
          const ghCmd = f.level === 'error' ? 'error' : f.level === 'warning' ? 'warning' : 'notice';
          const safeTitle = escapeGhProp(f.ruleId);
          const loc = f.uri
            ? ` file=${escapeGhProp(f.uri)}${f.startLine > 0 ? `,line=${f.startLine}` : ''},title=${safeTitle}`
            : ` title=${safeTitle}`;
          process.stdout.write(`::${ghCmd}${loc}::${escapeGhData(f.message)}\n`);
        }
      }

      if (prComment) {
        if (process.env.GITHUB_TOKEN && process.env.GITHUB_REPOSITORY && process.env.GITHUB_EVENT_PATH) {
          const ev = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, 'utf8')) as {
            pull_request?: { number?: number };
          };
          if (ev.pull_request?.number) {
            await upsertStickyPrComment({
              repository: process.env.GITHUB_REPOSITORY,
              issueNumber: ev.pull_request.number,
              token: process.env.GITHUB_TOKEN,
              markdownBody: md,
              ...(process.env.GITHUB_API_URL ? { apiBaseUrl: process.env.GITHUB_API_URL } : {}),
            });
          } else {
            process.stderr.write('sarif-baseline warning: --pr-comment skipped (event payload has no pull_request.number)\n');
          }
        } else {
          process.stderr.write(
            'sarif-baseline warning: --pr-comment skipped (GITHUB_TOKEN, GITHUB_REPOSITORY, or GITHUB_EVENT_PATH missing)\n',
          );
        }
      }

      if (failOn !== 'none') {
        const minRank = lookupLevelRank(failOn, 3);
        if (actionable.some((f) => lookupLevelRank(String(f.level), 2) >= minRank)) {
          return 1;
        }
      }
      return 0;
    }

    return emitError(`Unknown command "${cmd}". Run with --help for usage.`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return emitError(msg);
  }
}

/* v8 ignore start */
function isMainModule(): boolean {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(process.argv[1]));
  } catch {
    return false;
  }
}

if (isMainModule()) {
  runCli(process.argv.slice(2)).then((c) => {
    process.exitCode = c;
  });
}
/* v8 ignore stop */
