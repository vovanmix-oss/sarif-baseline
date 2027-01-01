import {
  computeLineFingerprint,
  normalizeArtifactUri,
  type SarifLevel,
  type SarifLog,
  type SarifResult,
  type SarifRun,
} from 'ci-report-kit';

export const STICKY_COMMENT_MARKER = '<!-- vovanmix-oss/sarif-baseline -->';

export interface BaselineEntry {
  ruleId: string;
  uri: string;
  fingerprint: string;
  startLine?: number;
  message?: string;
  justification?: string;
  /** Optional ISO date (`YYYY-MM-DD`). Once `today > expiresAt`, the entry fails CI as `expiredBaseline`. */
  expiresAt?: string;
}

export interface BaselineDocument {
  version: 1;
  generator: 'sarif-baseline';
  entries: BaselineEntry[];
}

export interface ClassifiedFinding {
  status: 'new' | 'unchanged' | 'fixed' | 'suppressed' | 'expiredBaseline';
  toolName: string;
  ruleId: string;
  level: SarifLevel;
  uri: string;
  startLine: number;
  fingerprint: string;
  message: string;
  expiredOn?: string;
}

export interface DifferentialReport {
  newFindings: ClassifiedFinding[];
  expiredBaselineFindings: ClassifiedFinding[];
  fixedFindings: ClassifiedFinding[];
  unchangedFindings: ClassifiedFinding[];
  suppressedFindings: ClassifiedFinding[];
}

const HUNK_RE = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/;

export function parseGitDiffLineMap(patchText: string): Map<string, { newLine: number; delta: number }[]> {
  const byFile = new Map<string, Map<number, number>>();
  let curFile: string | null = null;
  let oldLn = 0;
  let newLn = 0;
  let inHunk = false;

  for (const raw of patchText.split(/\r?\n/)) {
    if (raw.startsWith('+++ ')) {
      let target = raw.slice(4).trim();
      if (target.startsWith('"') && target.endsWith('"')) {
        target = target.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
      }
      target = target.replace(/^b\//, '');
      curFile = target === '/dev/null' ? null : normalizeArtifactUri(target);
      if (curFile && !byFile.has(curFile)) byFile.set(curFile, new Map());
      inHunk = false;
      continue;
    }
    if (raw.startsWith('--- ')) {
      inHunk = false;
      continue;
    }
    const hm = HUNK_RE.exec(raw);
    if (hm && curFile) {
      oldLn = Number(hm[1]);
      newLn = Number(hm[2]);
      inHunk = true;
      byFile.get(curFile)!.set(newLn - 1, oldLn - 1);
      continue;
    }
    if (!inHunk || !curFile || raw.startsWith('\\')) continue;
    const fmap = byFile.get(curFile)!;
    if (raw.startsWith(' ')) {
      fmap.set(newLn, oldLn);
      oldLn++;
      newLn++;
    } else if (raw.startsWith('-')) {
      oldLn++;
    } else if (raw.startsWith('+')) {
      newLn++;
    }
  }

  const out = new Map<string, { newLine: number; delta: number }[]>();
  for (const [f, fmap] of byFile) {
    const anchors = Array.from(fmap.entries())
      .filter(([nl, ol]) => nl >= 0 && ol >= 0)
      .map(([nl, ol]) => ({ newLine: nl, delta: nl - ol }))
      .sort((a, b) => a.newLine - b.newLine);
    if (anchors.length > 0) out.set(f, anchors);
  }
  return out;
}

function remapHeadToBaseLine(
  uri: string,
  headLine: number,
  anchorsMap: Map<string, { newLine: number; delta: number }[]>,
): number {
  const anchors = anchorsMap.get(uri);
  if (!anchors || headLine <= 0) return headLine;
  let delta = 0;
  for (const a of anchors) {
    if (a.newLine <= headLine) delta = a.delta;
    else break;
  }
  return Math.max(1, headLine - delta);
}

function resolveEffectiveLevel(run: SarifRun, res: SarifResult): SarifLevel {
  if (res.level) return res.level;
  if (res.kind === 'pass' || res.kind === 'notApplicable' || res.kind === 'informational') return 'none';
  const rules = run.tool.driver.rules ?? [];
  if (res.ruleIndex !== undefined && rules[res.ruleIndex]?.defaultConfiguration?.level) {
    return rules[res.ruleIndex]!.defaultConfiguration!.level!;
  }
  if (res.ruleId) {
    const found = rules.find((r) => r.id === res.ruleId);
    if (found?.defaultConfiguration?.level) return found.defaultConfiguration.level;
  }
  return 'warning';
}

function isAcceptedSuppression(res: SarifResult): boolean {
  if (!res.suppressions || res.suppressions.length === 0) return false;
  return res.suppressions.every((s) => s.status === undefined || s.status === 'accepted');
}

function extractResultInfo(run: SarifRun, res: SarifResult) {
  const ploc = res.locations?.[0]?.physicalLocation;
  const rawUri = ploc?.artifactLocation?.uri ?? '';
  const uri = rawUri ? normalizeArtifactUri(rawUri) : '';
  const startLine = ploc?.region?.startLine ?? 0;
  const ruleId = res.ruleId ?? 'unknown';
  const snippet = ploc?.region?.snippet?.text;
  const existingFp = res.partialFingerprints?.primaryLocationLineHash;
  const fingerprint =
    existingFp ??
    computeLineFingerprint({
      lineContent: snippet ?? `${uri}:${res.message.text}`,
      ruleId,
    });

  return {
    toolName: run.tool.driver.name,
    ruleId,
    level: resolveEffectiveLevel(run, res),
    uri,
    startLine,
    fingerprint,
    message: res.message.text,
  };
}

export function createBaselineFromSarif(
  log: SarifLog,
  options: { expiresAt?: string; justification?: string } = {},
): BaselineDocument {
  const entries: BaselineEntry[] = [];
  const seen = new Set<string>();

  for (const run of log.runs) {
    for (const res of run.results ?? []) {
      if (isAcceptedSuppression(res)) continue;
      const info = extractResultInfo(run, res);
      const dedup = `${info.ruleId}|${info.uri}|${info.fingerprint}|${info.startLine}`;
      if (seen.has(dedup)) continue;
      seen.add(dedup);
      entries.push({
        ruleId: info.ruleId,
        uri: info.uri,
        fingerprint: info.fingerprint,
        ...(info.startLine > 0 ? { startLine: info.startLine } : {}),
        message: info.message,
        ...(options.justification ? { justification: options.justification } : {}),
        ...(options.expiresAt ? { expiresAt: options.expiresAt } : {}),
      });
    }
  }
  return { version: 1, generator: 'sarif-baseline', entries };
}

export function compareSarifAgainstBaseline(
  headLog: SarifLog,
  options: {
    baseLog?: SarifLog;
    baselineDoc?: BaselineDocument;
    unifiedDiff?: string;
    todayIso?: string; // YYYY-MM-DD
  },
): DifferentialReport {
  const today = options.todayIso ?? new Date().toISOString().slice(0, 10);
  const diffMap = options.unifiedDiff ? parseGitDiffLineMap(options.unifiedDiff) : new Map();

  interface PoolItem {
    ruleId: string;
    uri: string;
    fingerprint: string;
    startLine: number;
    message: string;
    toolName: string;
    level: SarifLevel;
    expiresAt?: string;
    matched: boolean;
  }

  const pool: PoolItem[] = [];
  if (options.baselineDoc) {
    for (const e of options.baselineDoc.entries) {
      pool.push({
        ruleId: e.ruleId,
        uri: e.uri ? normalizeArtifactUri(e.uri) : '',
        fingerprint: e.fingerprint,
        startLine: e.startLine ?? 0,
        message: e.message ?? '',
        toolName: 'baseline',
        level: 'warning',
        ...(e.expiresAt ? { expiresAt: e.expiresAt } : {}),
        matched: false,
      });
    }
  }
  if (options.baseLog) {
    for (const run of options.baseLog.runs) {
      for (const res of run.results ?? []) {
        if (isAcceptedSuppression(res)) continue;
        const info = extractResultInfo(run, res);
        pool.push({ ...info, matched: false });
      }
    }
  }

  const report: DifferentialReport = {
    newFindings: [],
    expiredBaselineFindings: [],
    fixedFindings: [],
    unchangedFindings: [],
    suppressedFindings: [],
  };

  const poolByRuleUri = new Map<string, typeof pool>();
  for (const p of pool) {
    const bucketKey = `${p.ruleId}\0${p.uri}`;
    let bucket = poolByRuleUri.get(bucketKey);
    if (!bucket) {
      bucket = [];
      poolByRuleUri.set(bucketKey, bucket);
    }
    bucket.push(p);
  }

  for (const run of headLog.runs) {
    for (const res of run.results ?? []) {
      const info = extractResultInfo(run, res);
      if (isAcceptedSuppression(res)) {
        report.suppressedFindings.push({ status: 'suppressed', ...info });
        continue;
      }

      const remappedLine = remapHeadToBaseLine(info.uri, info.startLine, diffMap);
      const bucket = poolByRuleUri.get(`${info.ruleId}\0${info.uri}`) ?? [];

      let hit = bucket.find(
        (p) =>
          !p.matched &&
          p.startLine > 0 &&
          p.startLine === remappedLine &&
          (!p.message || p.message === info.message),
      );
      if (!hit) {
        hit = bucket.find((p) => !p.matched && p.fingerprint === info.fingerprint);
      }

      if (hit) {
        hit.matched = true;
        if (hit.expiresAt && hit.expiresAt < today) {
          report.expiredBaselineFindings.push({
            status: 'expiredBaseline',
            ...info,
            expiredOn: hit.expiresAt,
          });
        } else {
          report.unchangedFindings.push({ status: 'unchanged', ...info });
        }
      } else {
        report.newFindings.push({ status: 'new', ...info });
      }
    }
  }

  for (const p of pool) {
    if (!p.matched) {
      report.fixedFindings.push({
        status: 'fixed',
        toolName: p.toolName,
        ruleId: p.ruleId,
        level: p.level,
        uri: p.uri,
        startLine: p.startLine,
        fingerprint: p.fingerprint,
        message: p.message,
      });
    }
  }

  return report;
}

export function formatDifferentialMarkdown(report: DifferentialReport): string {
  const actionable = [...report.newFindings, ...report.expiredBaselineFindings];
  const lines = [
    STICKY_COMMENT_MARKER,
    '### SARIF Baseline & PR Differential Gate',
    '',
    `- **New findings**: ${report.newFindings.length}`,
    `- **Expired baseline waivers**: ${report.expiredBaselineFindings.length}`,
    `- **Fixed findings**: ${report.fixedFindings.length}`,
    `- **Unchanged baseline findings**: ${report.unchangedFindings.length}`,
    `- **Suppressed findings**: ${report.suppressedFindings.length}`,
  ];

  if (actionable.length > 0) {
    lines.push('', '| Status | Level | Rule | Location | Message |', '| :--- | :--- | :--- | :--- | :--- |');
    for (const f of actionable.slice(0, 50)) {
      const tag = f.status === 'expiredBaseline' ? `EXPIRED (${f.expiredOn})` : 'NEW';
      const loc = f.uri ? `\`${f.uri}${f.startLine > 0 ? `:${f.startLine}` : ''}\`` : '-';
      const msg = f.message.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
      lines.push(`| **${tag}** | \`${f.level}\` | \`${f.ruleId}\` | ${loc} | ${msg} |`);
    }
  }
  return lines.join('\n') + '\n';
}

export async function upsertStickyPrComment(options: {
  repository: string; // owner/repo
  issueNumber: number;
  token: string;
  markdownBody: string;
  apiBaseUrl?: string;
  fetchImpl?: typeof globalThis.fetch;
}): Promise<{ action: 'created' | 'updated'; commentId: number }> {
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const api = (options.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const headers = {
    Authorization: `Bearer ${options.token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'User-Agent': 'sarif-baseline/0.1.0',
  };

  const comments: { id: number; body?: string }[] = [];
  let nextUrl: string | null = `${api}/repos/${options.repository}/issues/${options.issueNumber}/comments?per_page=100`;
  while (nextUrl) {
    const listRes = await fetchFn(nextUrl, { headers });
    if (!listRes.ok) {
      throw new Error(`GitHub list PR comments failed: HTTP ${listRes.status}`);
    }
    const page = (await listRes.json()) as { id: number; body?: string }[];
    comments.push(...page);
    const linkHdr = listRes.headers.get('link') ?? '';
    const nextMatch = /<([^>]+)>;\s*rel="next"/.exec(linkHdr);
    nextUrl = nextMatch ? nextMatch[1]! : null;
  }
  const existing = comments.find((c) => c.body?.includes(STICKY_COMMENT_MARKER));

  if (existing) {
    const patchRes = await fetchFn(
      `${api}/repos/${options.repository}/issues/comments/${existing.id}`,
      {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ body: options.markdownBody }),
      },
    );
    if (!patchRes.ok) throw new Error(`Failed updating PR comment: HTTP ${patchRes.status}`);
    return { action: 'updated', commentId: existing.id };
  }

  const postRes = await fetchFn(
    `${api}/repos/${options.repository}/issues/${options.issueNumber}/comments`,
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ body: options.markdownBody }),
    },
  );
  if (!postRes.ok) throw new Error(`Failed creating PR comment: HTTP ${postRes.status}`);
  const created = (await postRes.json()) as { id: number };
  return { action: 'created', commentId: created.id };
}
