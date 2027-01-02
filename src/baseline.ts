import {
  computeLineFingerprint,
  normalizeArtifactUri,
  type SarifLevel,
  type SarifLog,
  type SarifReportingDescriptor,
  type SarifResult,
  type SarifRun,
} from 'ci-report-kit';

export const SARIF_BASELINE_VERSION = '0.1.1';
export const STICKY_COMMENT_MARKER = '<!-- vovanmix-oss/sarif-baseline -->';

export interface BaselineEntry {
  toolName?: string;
  ruleId: string;
  level?: SarifLevel;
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

export interface ParsedGitDiffDetails {
  lineMap: Map<string, { newLine: number; delta: number }[]>;
  addedLines: Map<string, Set<number>>;
  renames: Map<string, string>;
}

const HUNK_RE = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/;
const REPO_SLUG_RE = /^(?!\.\.?\/)[A-Za-z0-9_.-]+\/(?!\.\.?$)[A-Za-z0-9_.-]+$/;
const MAX_COMMENT_PAGES = 50;

/**
 * Decodes C-escaped git diff quoted paths (`"b/src/caf\303\251 \"1\".ts"`) at the UTF-8 byte level
 * and strips unquoted trailing `\t<timestamp>` diff header metadata.
 */
export function unquoteGitDiffPath(rawHeaderRest: string): string {
  const trimmed = rawHeaderRest.trim();
  if (!trimmed.startsWith('"')) {
    const tabIdx = trimmed.indexOf('\t');
    return (tabIdx === -1 ? trimmed : trimmed.slice(0, tabIdx)).trim();
  }
  const bytes: number[] = [];
  let i = 1;
  while (i < trimmed.length) {
    const ch = trimmed[i]!;
    if (ch === '"') {
      break;
    }
    if (ch === '\\' && i + 1 < trimmed.length) {
      const next = trimmed[++i]!;
      if (next >= '0' && next <= '7') {
        let oct = next;
        if (i + 1 < trimmed.length && trimmed[i + 1]! >= '0' && trimmed[i + 1]! <= '7') oct += trimmed[++i]!;
        if (i + 1 < trimmed.length && trimmed[i + 1]! >= '0' && trimmed[i + 1]! <= '7') oct += trimmed[++i]!;
        bytes.push(Number.parseInt(oct, 8) & 0xff);
      } else if (next === 'n') bytes.push(0x0a);
      else if (next === 'r') bytes.push(0x0d);
      else if (next === 't') bytes.push(0x09);
      else if (next === 'b') bytes.push(0x08);
      else if (next === 'f') bytes.push(0x0c);
      else if (next === 'v') bytes.push(0x0b);
      else if (next === 'a') bytes.push(0x07);
      else bytes.push(next.charCodeAt(0));
    } else {
      const encoded = Buffer.from(ch, 'utf8');
      for (const b of encoded) bytes.push(b);
    }
    i++;
  }
  return Buffer.from(bytes).toString('utf8');
}

export function parseGitDiffDetails(patchText: string): ParsedGitDiffDetails {
  const byFile = new Map<string, Map<number, number>>();
  const addedLines = new Map<string, Set<number>>();
  const renames = new Map<string, string>();

  let pendingOldFile: string | null = null;
  let pendingRenameFrom: string | null = null;
  let curFile: string | null = null;
  let oldLn = 0;
  let newLn = 0;
  let oldRem = 0;
  let newRem = 0;
  let inHunk = false;

  const finalizeHunk = (): void => {
    if (inHunk && curFile) {
      byFile.get(curFile)!.set(Math.max(0, newLn), Math.max(0, oldLn));
    }
    inHunk = false;
    oldRem = 0;
    newRem = 0;
  };

  for (const raw of patchText.split(/\r?\n/)) {
    const hunkStillActive = inHunk && (oldRem > 0 || newRem > 0);

    if (!hunkStillActive) {
      if (raw.startsWith('diff --git ')) {
        finalizeHunk();
        pendingOldFile = null;
        pendingRenameFrom = null;
        continue;
      }
      if (raw.startsWith('rename from ')) {
        finalizeHunk();
        pendingRenameFrom = normalizeArtifactUri(unquoteGitDiffPath(raw.slice('rename from '.length)));
        continue;
      }
      if (raw.startsWith('rename to ')) {
        finalizeHunk();
        const renTo = normalizeArtifactUri(unquoteGitDiffPath(raw.slice('rename to '.length)));
        if (pendingRenameFrom && renTo && renTo !== pendingRenameFrom) {
          renames.set(renTo, pendingRenameFrom);
        }
        curFile = renTo || null;
        if (curFile && !byFile.has(curFile)) byFile.set(curFile, new Map());
        continue;
      }
      if (raw.startsWith('--- ')) {
        finalizeHunk();
        const parsedOld = unquoteGitDiffPath(raw.slice(4)).replace(/^a\//, '');
        pendingOldFile = parsedOld === '/dev/null' ? null : normalizeArtifactUri(parsedOld);
        continue;
      }
      if (raw.startsWith('+++ ')) {
        finalizeHunk();
        const parsedNew = unquoteGitDiffPath(raw.slice(4)).replace(/^b\//, '');
        curFile = parsedNew === '/dev/null' ? null : normalizeArtifactUri(parsedNew);
        if (curFile) {
          if (!byFile.has(curFile)) byFile.set(curFile, new Map());
          if (!addedLines.has(curFile)) addedLines.set(curFile, new Set());
          const oldCandidate = pendingRenameFrom ?? pendingOldFile;
          if (oldCandidate && oldCandidate !== curFile) {
            renames.set(curFile, oldCandidate);
          }
        }
        continue;
      }

      const hm = HUNK_RE.exec(raw);
      if (hm && curFile) {
        finalizeHunk();
        const oStart = Number(hm[1]);
        const oCount = hm[2] !== undefined ? Number(hm[2]) : 1;
        const nStart = Number(hm[3]);
        const nCount = hm[4] !== undefined ? Number(hm[4]) : 1;

        oldRem = oCount;
        newRem = nCount;
        oldLn = oCount === 0 ? oStart + 1 : oStart;
        newLn = nCount === 0 ? nStart + 1 : nStart;
        inHunk = true;

        const fmap = byFile.get(curFile)!;
        if (oCount === 0) {
          // Pure insertion after `oStart`: lines <= nStart - 1 map with pre-insertion offset
          fmap.set(Math.max(0, nStart - 1), Math.max(0, oStart));
        } else if (nCount === 0) {
          // Pure deletion after `nStart`: lines <= nStart map to oStart - 1
          fmap.set(Math.max(0, nStart), Math.max(0, oStart - 1));
        } else {
          fmap.set(Math.max(0, nStart - 1), Math.max(0, oStart - 1));
        }
        if (oldRem === 0 && newRem === 0) {
          finalizeHunk();
        }
        continue;
      }
    }

    if (!inHunk || !curFile) continue;
    if (raw.startsWith('\\')) continue;

    const fmap = byFile.get(curFile)!;
    if (raw.startsWith(' ')) {
      fmap.set(newLn, oldLn);
      oldLn++;
      newLn++;
      if (oldRem > 0) oldRem--;
      if (newRem > 0) newRem--;
    } else if (raw.startsWith('-')) {
      oldLn++;
      if (oldRem > 0) oldRem--;
    } else if (raw.startsWith('+')) {
      let aset = addedLines.get(curFile);
      if (!aset) {
        aset = new Set();
        addedLines.set(curFile, aset);
      }
      aset.add(newLn);
      newLn++;
      if (newRem > 0) newRem--;
    }

    if (oldRem === 0 && newRem === 0) {
      finalizeHunk();
    }
  }
  finalizeHunk();

  const lineMap = new Map<string, { newLine: number; delta: number }[]>();
  for (const [f, fmap] of byFile) {
    const anchors = Array.from(fmap.entries())
      .filter(([nl, ol]) => nl >= 0 && ol >= 0)
      .map(([nl, ol]) => ({ newLine: nl, delta: nl - ol }))
      .sort((a, b) => a.newLine - b.newLine);
    if (anchors.length > 0) lineMap.set(f, anchors);
  }
  return { lineMap, addedLines, renames };
}

export function parseGitDiffLineMap(patchText: string): Map<string, { newLine: number; delta: number }[]> {
  return parseGitDiffDetails(patchText).lineMap;
}

function remapHeadToBaseLine(
  uri: string,
  headLine: number,
  anchorsMap: Map<string, { newLine: number; delta: number }[]>,
  addedLinesMap?: Map<string, Set<number>>,
): number {
  if (headLine <= 0) return headLine;
  if (addedLinesMap?.get(uri)?.has(headLine)) {
    // Newly inserted `+` line did not exist at a line coordinate in base; rely on fingerprint match only
    return 0;
  }
  const anchors = anchorsMap.get(uri);
  if (!anchors) return headLine;
  let delta = 0;
  for (const a of anchors) {
    if (a.newLine <= headLine) delta = a.delta;
    else break;
  }
  return Math.max(1, headLine - delta);
}

function buildRulesByIdMap(run: SarifRun): Map<string, SarifReportingDescriptor> {
  const map = new Map<string, SarifReportingDescriptor>();
  for (const r of run.tool?.driver?.rules ?? []) {
    if (r?.id && !map.has(r.id)) {
      map.set(r.id, r);
    }
  }
  return map;
}

function resolveEffectiveLevel(
  run: SarifRun,
  res: SarifResult,
  rulesById: Map<string, SarifReportingDescriptor>,
  resolvedRuleId: string,
): SarifLevel {
  if (res.level === 'none' || res.level === 'note' || res.level === 'warning' || res.level === 'error') {
    return res.level;
  }
  if (res.kind === 'pass' || res.kind === 'notApplicable' || res.kind === 'informational') {
    return 'none';
  }
  const rules = run.tool?.driver?.rules ?? [];
  if (res.ruleIndex !== undefined && rules[res.ruleIndex]?.defaultConfiguration?.level) {
    return rules[res.ruleIndex]!.defaultConfiguration!.level!;
  }
  const found = rulesById.get(resolvedRuleId);
  if (found?.defaultConfiguration?.level) return found.defaultConfiguration.level;
  return 'warning';
}

export function isAcceptedSuppression(res: SarifResult): boolean {
  if (!Array.isArray(res.suppressions) || res.suppressions.length === 0) return false;
  return res.suppressions.some((s) => s && (s.status === undefined || s.status === 'accepted'));
}

function joinUriBase(baseUri: string, childUri: string): string {
  if (!baseUri) return childUri;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(childUri)) return childUri;
  const cleanBase = baseUri.endsWith('/') ? baseUri : `${baseUri}/`;
  return `${cleanBase}${childUri.replace(/^\/+/, '')}`;
}

function resolveUriWithBaseIds(
  rawUri: string,
  uriBaseId: string | undefined,
  originalUriBaseIds: Record<string, { uri?: string; uriBaseId?: string }> | undefined,
): string {
  if (!uriBaseId || !originalUriBaseIds || typeof originalUriBaseIds !== 'object') {
    return rawUri;
  }
  let currentUri = rawUri;
  let currentBaseId: string | undefined = uriBaseId;
  const visited = new Set<string>();

  while (currentBaseId && !visited.has(currentBaseId) && Object.hasOwn(originalUriBaseIds, currentBaseId)) {
    visited.add(currentBaseId);
    const entry: { uri?: string; uriBaseId?: string } | undefined = originalUriBaseIds[currentBaseId];
    if (entry?.uri) {
      currentUri = joinUriBase(entry.uri, currentUri);
    }
    currentBaseId = entry?.uriBaseId;
  }
  return currentUri;
}

function extractResultInfo(
  run: SarifRun,
  res: SarifResult,
  rulesById: Map<string, SarifReportingDescriptor>,
) {
  const ploc = res.locations?.[0]?.physicalLocation;
  const rules = run.tool?.driver?.rules ?? [];
  const indexedRule = res.ruleIndex !== undefined ? rules[res.ruleIndex] : undefined;
  const ruleId = res.ruleId ?? indexedRule?.id ?? 'unknown';

  const artLoc = ploc?.artifactLocation;
  const runArtifacts = (run as unknown as { artifacts?: Array<{ location?: { uri?: string; uriBaseId?: string } }> })
    .artifacts;
  const indexedArt =
    !artLoc?.uri && artLoc?.index !== undefined && Array.isArray(runArtifacts)
      ? runArtifacts[artLoc.index]?.location
      : undefined;

  const baseMap = (
    run as unknown as { originalUriBaseIds?: Record<string, { uri?: string; uriBaseId?: string }> }
  ).originalUriBaseIds;
  const rawUriUnresolved = artLoc?.uri ?? indexedArt?.uri ?? '';
  const effectiveBaseId = artLoc?.uriBaseId ?? indexedArt?.uriBaseId;
  const resolvedRawUri = rawUriUnresolved
    ? resolveUriWithBaseIds(rawUriUnresolved, effectiveBaseId, baseMap)
    : '';
  const uri = resolvedRawUri ? normalizeArtifactUri(resolvedRawUri) : '';

  const startLine =
    typeof ploc?.region?.startLine === 'number' && Number.isInteger(ploc.region.startLine) && ploc.region.startLine > 0
      ? ploc.region.startLine
      : 0;

  const messageObj = res.message as { text?: string; id?: string } | undefined;
  const messageText =
    typeof messageObj?.text === 'string'
      ? messageObj.text
      : typeof messageObj?.id === 'string'
        ? messageObj.id
        : '';

  const snippet = ploc?.region?.snippet?.text;
  const existingFp = res.partialFingerprints?.primaryLocationLineHash;
  const fingerprint =
    existingFp ??
    computeLineFingerprint({
      lineContent: snippet ?? `${uri}:${messageText}`,
      ruleId,
    });

  return {
    toolName: run.tool?.driver?.name ?? 'unknown-tool',
    ruleId,
    level: resolveEffectiveLevel(run, res, rulesById, ruleId),
    uri,
    startLine,
    fingerprint,
    message: messageText,
  };
}

export function createBaselineFromSarif(
  log: SarifLog,
  options: { expiresAt?: string; justification?: string } = {},
): BaselineDocument {
  const entries: BaselineEntry[] = [];

  for (const run of log.runs ?? []) {
    const rulesById = buildRulesByIdMap(run);
    for (const res of run.results ?? []) {
      if (isAcceptedSuppression(res)) continue;
      const info = extractResultInfo(run, res, rulesById);
      entries.push({
        toolName: info.toolName,
        ruleId: info.ruleId,
        level: info.level,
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

interface PoolItem {
  ruleId: string;
  uri: string;
  fingerprint: string;
  startLine: number;
  message: string;
  toolName: string;
  hasExplicitTool: boolean;
  level: SarifLevel;
  expiresAt?: string;
  matched: boolean;
}

class IndexedBucket {
  private readonly byLine = new Map<number, PoolItem[]>();
  private readonly byFp = new Map<string, PoolItem[]>();

  add(item: PoolItem): void {
    if (item.startLine > 0) {
      let arr = this.byLine.get(item.startLine);
      if (!arr) {
        arr = [];
        this.byLine.set(item.startLine, arr);
      }
      arr.push(item);
    }
    let fpArr = this.byFp.get(item.fingerprint);
    if (!fpArr) {
      fpArr = [];
      this.byFp.set(item.fingerprint, fpArr);
    }
    fpArr.push(item);
  }

  matchByLine(remappedLine: number, headMessage: string): PoolItem | undefined {
    if (remappedLine <= 0) return undefined;
    const arr = this.byLine.get(remappedLine);
    if (!arr) return undefined;
    for (let i = 0; i < arr.length; i++) {
      const p = arr[i]!;
      if (!p.matched && (!p.message || p.message === headMessage)) {
        return p;
      }
    }
    return undefined;
  }

  matchByFingerprint(fp: string): PoolItem | undefined {
    const arr = this.byFp.get(fp);
    if (!arr) return undefined;
    while (arr.length > 0 && arr[0]!.matched) {
      arr.shift();
    }
    for (let i = 0; i < arr.length; i++) {
      const p = arr[i]!;
      if (!p.matched) return p;
    }
    return undefined;
  }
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
  const diffDetails = options.unifiedDiff
    ? parseGitDiffDetails(options.unifiedDiff)
    : { lineMap: new Map(), addedLines: new Map(), renames: new Map<string, string>() };

  const hasExplicitBaselineSource = Boolean(options.baseLog || options.baselineDoc);
  const pool: PoolItem[] = [];

  if (options.baselineDoc) {
    for (const e of options.baselineDoc.entries ?? []) {
      const hasExplicitTool = typeof e.toolName === 'string' && e.toolName.length > 0;
      pool.push({
        ruleId: e.ruleId,
        uri: e.uri ? normalizeArtifactUri(e.uri) : '',
        fingerprint: e.fingerprint,
        startLine: e.startLine ?? 0,
        message: e.message ?? '',
        toolName: hasExplicitTool ? e.toolName! : 'baseline',
        hasExplicitTool,
        level: e.level ?? 'warning',
        ...(e.expiresAt ? { expiresAt: e.expiresAt } : {}),
        matched: false,
      });
    }
  }
  if (options.baseLog) {
    for (const run of options.baseLog.runs ?? []) {
      const rulesById = buildRulesByIdMap(run);
      for (const res of run.results ?? []) {
        if (isAcceptedSuppression(res)) continue;
        const info = extractResultInfo(run, res, rulesById);
        pool.push({ ...info, hasExplicitTool: true, matched: false });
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

  const buckets = new Map<string, IndexedBucket>();
  const addPoolToBucket = (key: string, item: PoolItem): void => {
    let b = buckets.get(key);
    if (!b) {
      b = new IndexedBucket();
      buckets.set(key, b);
    }
    b.add(item);
  };

  for (const p of pool) {
    if (p.hasExplicitTool) {
      addPoolToBucket(`${p.toolName}\0${p.ruleId}\0${p.uri}`, p);
    } else {
      addPoolToBucket(`*legacy*\0${p.ruleId}\0${p.uri}`, p);
    }
  }

  for (const run of headLog.runs ?? []) {
    const rulesById = buildRulesByIdMap(run);
    for (const res of run.results ?? []) {
      const info = extractResultInfo(run, res, rulesById);
      if (isAcceptedSuppression(res)) {
        report.suppressedFindings.push({ status: 'suppressed', ...info });
        continue;
      }

      if (!hasExplicitBaselineSource) {
        const bState = (res as { baselineState?: string }).baselineState;
        if (bState === 'unchanged') {
          report.unchangedFindings.push({ status: 'unchanged', ...info });
          continue;
        }
        if (bState === 'absent') {
          report.fixedFindings.push({ status: 'fixed', ...info });
          continue;
        }
      }

      const baseLookupUri = diffDetails.renames.get(info.uri) ?? info.uri;
      const remappedLine = remapHeadToBaseLine(info.uri, info.startLine, diffDetails.lineMap, diffDetails.addedLines);

      const primaryBucket = buckets.get(`${info.toolName}\0${info.ruleId}\0${baseLookupUri}`);
      const legacyBucket = buckets.get(`*legacy*\0${info.ruleId}\0${baseLookupUri}`);

      let hit =
        primaryBucket?.matchByLine(remappedLine, info.message) ??
        legacyBucket?.matchByLine(remappedLine, info.message);
      if (!hit) {
        hit =
          primaryBucket?.matchByFingerprint(info.fingerprint) ??
          legacyBucket?.matchByFingerprint(info.fingerprint);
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

export function escapeMarkdownCell(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '&#96;')
    .replace(/[\r\n]+/g, ' ')
    .trim();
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
      const tag =
        f.status === 'expiredBaseline' ? `EXPIRED (${escapeMarkdownCell(f.expiredOn ?? '')})` : 'NEW';
      const safeUri = escapeMarkdownCell(f.uri);
      const loc = safeUri ? `\`${safeUri}${f.startLine > 0 ? `:${f.startLine}` : ''}\`` : '-';
      const safeLevel = escapeMarkdownCell(String(f.level));
      const safeRule = escapeMarkdownCell(f.ruleId);
      const msg = escapeMarkdownCell(f.message);
      lines.push(`| **${tag}** | \`${safeLevel}\` | \`${safeRule}\` | ${loc} | ${msg} |`);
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
  timeoutMs?: number;
}): Promise<{ action: 'created' | 'updated'; commentId: number }> {
  if (!REPO_SLUG_RE.test(options.repository)) {
    throw new Error(`Invalid GitHub repository slug "${options.repository}"; expected "owner/repo"`);
  }
  if (!Number.isInteger(options.issueNumber) || options.issueNumber < 1) {
    throw new Error(`Invalid pull request issueNumber "${String(options.issueNumber)}"`);
  }

  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const api = (options.apiBaseUrl ?? 'https://api.github.com').replace(/\/+$/, '');
  const apiParsed = new URL(api);
  const timeoutMs = options.timeoutMs ?? 15_000;
  const headers = {
    Authorization: `Bearer ${options.token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'User-Agent': `sarif-baseline/${SARIF_BASELINE_VERSION}`,
  };

  const commentsEndpointUrl = new URL(`${api}/repos/${options.repository}/issues/${options.issueNumber}/comments`);
  const comments: { id: number; body?: string }[] = [];
  let nextUrl: string | null = `${commentsEndpointUrl.toString()}?per_page=100`;
  let pagesFetched = 0;

  while (nextUrl) {
    if (++pagesFetched > MAX_COMMENT_PAGES) {
      break;
    }
    const listRes = await fetchFn(nextUrl, { headers, signal: AbortSignal.timeout(timeoutMs) });
    if (!listRes.ok) {
      throw new Error(`GitHub list PR comments failed: HTTP ${listRes.status}`);
    }
    const page: unknown = await listRes.json();
    if (!Array.isArray(page)) {
      throw new Error('GitHub list PR comments returned non-array JSON payload');
    }
    comments.push(...(page as { id: number; body?: string }[]));

    const linkHdr = listRes.headers.get('link') ?? '';
    const nextMatch = /<([^>]+)>;\s*rel\s*=\s*"?next"?/i.exec(linkHdr);
    if (!nextMatch) {
      nextUrl = null;
    } else {
      const candidate = new URL(nextMatch[1]!, api);
      if (candidate.origin !== apiParsed.origin || candidate.pathname !== commentsEndpointUrl.pathname) {
        throw new Error(
          `Refusing to send Authorization header to untrusted Link pagination URL "${candidate.origin}${candidate.pathname}"`,
        );
      }
      nextUrl = candidate.toString();
    }
  }

  const existing = comments.find((c) => typeof c?.body === 'string' && c.body.includes(STICKY_COMMENT_MARKER));

  if (existing) {
    const patchRes = await fetchFn(
      `${api}/repos/${options.repository}/issues/comments/${existing.id}`,
      {
        method: 'PATCH',
        headers,
        body: JSON.stringify({ body: options.markdownBody }),
        signal: AbortSignal.timeout(timeoutMs),
      },
    );
    if (!patchRes.ok) throw new Error(`Failed updating PR comment: HTTP ${patchRes.status}`);
    return { action: 'updated', commentId: existing.id };
  }

  const postRes = await fetchFn(
    commentsEndpointUrl.toString(),
    {
      method: 'POST',
      headers,
      body: JSON.stringify({ body: options.markdownBody }),
      signal: AbortSignal.timeout(timeoutMs),
    },
  );
  if (!postRes.ok) throw new Error(`Failed creating PR comment: HTTP ${postRes.status}`);
  const created = (await postRes.json()) as { id: number };
  return { action: 'created', commentId: created.id };
}
