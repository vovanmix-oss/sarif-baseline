#!/usr/bin/env node

// src/cli.ts
import { appendFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { realpathSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// node_modules/ci-report-kit/dist/fingerprint.js
var FNV_OFFSET_BASIS_64 = 0xcbf29ce484222325n;
var FNV_PRIME_64 = 0x100000001b3n;
var MASK_64 = 0xffffffffffffffffn;
function fnv1a64Hex(input) {
  const bytes = new TextEncoder().encode(input);
  let hash = FNV_OFFSET_BASIS_64;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = hash * FNV_PRIME_64 & MASK_64;
  }
  return hash.toString(16).padStart(16, "0");
}
function computeLineFingerprint(input) {
  const opts = typeof input === "string" ? { lineContent: input } : input;
  const canonicalLine = opts.lineContent.trim().replace(/\s+/g, " ");
  const payload = opts.ruleId ? `${opts.ruleId}\0${canonicalLine}` : canonicalLine;
  const scope = opts.scopeIndex ?? 1;
  return `${fnv1a64Hex(payload)}:${scope}`;
}
function stripFileScheme(raw) {
  let s = raw.trim().replace(/^file:\/\/localhost(?=\/|$)/i, "file://");
  if (s.startsWith("file:///")) {
    s = s.slice("file:///".length);
    if (!/^[A-Za-z]:/.test(s)) {
      s = "/" + s;
    }
  } else if (s.startsWith("file://")) {
    s = s.slice("file://".length);
  }
  return s;
}
function normalizeArtifactUri(rawPath, workspaceRoot) {
  let cleaned = stripFileScheme(rawPath).replace(/\\/g, "/");
  if (workspaceRoot) {
    let root = stripFileScheme(workspaceRoot).replace(/\\/g, "/").replace(/\/+$/, "");
    if (root.length > 0 && cleaned.startsWith(root + "/")) {
      cleaned = cleaned.slice(root.length + 1);
    } else if (cleaned === root) {
      cleaned = ".";
    }
  }
  cleaned = cleaned.replace(/^[A-Za-z]:\//, "");
  cleaned = cleaned.replace(/^\/+/, "");
  const parts = cleaned.split("/");
  const resolved = [];
  for (const part of parts) {
    if (!part || part === ".")
      continue;
    if (part === "..") {
      if (resolved.length > 0) {
        resolved.pop();
      }
      continue;
    }
    resolved.push(encodeUriSegment(part));
  }
  return resolved.length > 0 ? resolved.join("/") : "unknown";
}
function encodeUriSegment(segment) {
  let raw = segment;
  try {
    raw = decodeURIComponent(segment);
  } catch {
  }
  return encodeURIComponent(raw).replace(/%3A/gi, ":").replace(/%40/gi, "@");
}

// src/baseline.ts
var SARIF_BASELINE_VERSION = "0.1.1";
var STICKY_COMMENT_MARKER = "<!-- vovanmix-oss/sarif-baseline -->";
var HUNK_RE = /^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@/;
var REPO_SLUG_RE = /^(?!\.\.?\/)[A-Za-z0-9_.-]+\/(?!\.\.?$)[A-Za-z0-9_.-]+$/;
var MAX_COMMENT_PAGES = 50;
function unquoteGitDiffPath(rawHeaderRest) {
  const trimmed = rawHeaderRest.trim();
  if (!trimmed.startsWith('"')) {
    const tabIdx = trimmed.indexOf("	");
    return (tabIdx === -1 ? trimmed : trimmed.slice(0, tabIdx)).trim();
  }
  const bytes = [];
  let i = 1;
  while (i < trimmed.length) {
    const ch = trimmed[i];
    if (ch === '"') {
      break;
    }
    if (ch === "\\" && i + 1 < trimmed.length) {
      const next = trimmed[++i];
      if (next >= "0" && next <= "7") {
        let oct = next;
        if (i + 1 < trimmed.length && trimmed[i + 1] >= "0" && trimmed[i + 1] <= "7") oct += trimmed[++i];
        if (i + 1 < trimmed.length && trimmed[i + 1] >= "0" && trimmed[i + 1] <= "7") oct += trimmed[++i];
        bytes.push(Number.parseInt(oct, 8) & 255);
      } else if (next === "n") bytes.push(10);
      else if (next === "r") bytes.push(13);
      else if (next === "t") bytes.push(9);
      else if (next === "b") bytes.push(8);
      else if (next === "f") bytes.push(12);
      else if (next === "v") bytes.push(11);
      else if (next === "a") bytes.push(7);
      else bytes.push(next.charCodeAt(0));
    } else {
      const encoded = Buffer.from(ch, "utf8");
      for (const b of encoded) bytes.push(b);
    }
    i++;
  }
  return Buffer.from(bytes).toString("utf8");
}
function parseGitDiffDetails(patchText) {
  const byFile = /* @__PURE__ */ new Map();
  const addedLines = /* @__PURE__ */ new Map();
  const renames = /* @__PURE__ */ new Map();
  let pendingOldFile = null;
  let pendingRenameFrom = null;
  let curFile = null;
  let oldLn = 0;
  let newLn = 0;
  let oldRem = 0;
  let newRem = 0;
  let inHunk = false;
  const finalizeHunk = () => {
    if (inHunk && curFile) {
      byFile.get(curFile).set(Math.max(0, newLn), Math.max(0, oldLn));
    }
    inHunk = false;
    oldRem = 0;
    newRem = 0;
  };
  for (const raw of patchText.split(/\r?\n/)) {
    const hunkStillActive = inHunk && (oldRem > 0 || newRem > 0);
    if (!hunkStillActive) {
      if (raw.startsWith("diff --git ")) {
        finalizeHunk();
        pendingOldFile = null;
        pendingRenameFrom = null;
        continue;
      }
      if (raw.startsWith("rename from ")) {
        finalizeHunk();
        pendingRenameFrom = normalizeArtifactUri(unquoteGitDiffPath(raw.slice("rename from ".length)));
        continue;
      }
      if (raw.startsWith("rename to ")) {
        finalizeHunk();
        const renTo = normalizeArtifactUri(unquoteGitDiffPath(raw.slice("rename to ".length)));
        if (pendingRenameFrom && renTo && renTo !== pendingRenameFrom) {
          renames.set(renTo, pendingRenameFrom);
        }
        curFile = renTo || null;
        if (curFile && !byFile.has(curFile)) byFile.set(curFile, /* @__PURE__ */ new Map());
        continue;
      }
      if (raw.startsWith("--- ")) {
        finalizeHunk();
        const parsedOld = unquoteGitDiffPath(raw.slice(4)).replace(/^a\//, "");
        pendingOldFile = parsedOld === "/dev/null" ? null : normalizeArtifactUri(parsedOld);
        continue;
      }
      if (raw.startsWith("+++ ")) {
        finalizeHunk();
        const parsedNew = unquoteGitDiffPath(raw.slice(4)).replace(/^b\//, "");
        curFile = parsedNew === "/dev/null" ? null : normalizeArtifactUri(parsedNew);
        if (curFile) {
          if (!byFile.has(curFile)) byFile.set(curFile, /* @__PURE__ */ new Map());
          if (!addedLines.has(curFile)) addedLines.set(curFile, /* @__PURE__ */ new Set());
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
        const oCount = hm[2] !== void 0 ? Number(hm[2]) : 1;
        const nStart = Number(hm[3]);
        const nCount = hm[4] !== void 0 ? Number(hm[4]) : 1;
        oldRem = oCount;
        newRem = nCount;
        oldLn = oCount === 0 ? oStart + 1 : oStart;
        newLn = nCount === 0 ? nStart + 1 : nStart;
        inHunk = true;
        const fmap2 = byFile.get(curFile);
        if (oCount === 0) {
          fmap2.set(Math.max(0, nStart - 1), Math.max(0, oStart));
        } else if (nCount === 0) {
          fmap2.set(Math.max(0, nStart), Math.max(0, oStart - 1));
        } else {
          fmap2.set(Math.max(0, nStart - 1), Math.max(0, oStart - 1));
        }
        if (oldRem === 0 && newRem === 0) {
          finalizeHunk();
        }
        continue;
      }
    }
    if (!inHunk || !curFile) continue;
    if (raw.startsWith("\\")) continue;
    const fmap = byFile.get(curFile);
    if (raw.startsWith(" ")) {
      fmap.set(newLn, oldLn);
      oldLn++;
      newLn++;
      if (oldRem > 0) oldRem--;
      if (newRem > 0) newRem--;
    } else if (raw.startsWith("-")) {
      oldLn++;
      if (oldRem > 0) oldRem--;
    } else if (raw.startsWith("+")) {
      let aset = addedLines.get(curFile);
      if (!aset) {
        aset = /* @__PURE__ */ new Set();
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
  const lineMap = /* @__PURE__ */ new Map();
  for (const [f, fmap] of byFile) {
    const anchors = Array.from(fmap.entries()).filter(([nl, ol]) => nl >= 0 && ol >= 0).map(([nl, ol]) => ({ newLine: nl, delta: nl - ol })).sort((a, b) => a.newLine - b.newLine);
    if (anchors.length > 0) lineMap.set(f, anchors);
  }
  return { lineMap, addedLines, renames };
}
function remapHeadToBaseLine(uri, headLine, anchorsMap, addedLinesMap) {
  if (headLine <= 0) return headLine;
  if (addedLinesMap?.get(uri)?.has(headLine)) {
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
function buildRulesByIdMap(run) {
  const map = /* @__PURE__ */ new Map();
  for (const r of run.tool?.driver?.rules ?? []) {
    if (r?.id && !map.has(r.id)) {
      map.set(r.id, r);
    }
  }
  return map;
}
function resolveEffectiveLevel(run, res, rulesById, resolvedRuleId) {
  if (res.level === "none" || res.level === "note" || res.level === "warning" || res.level === "error") {
    return res.level;
  }
  if (res.kind === "pass" || res.kind === "notApplicable" || res.kind === "informational") {
    return "none";
  }
  const rules = run.tool?.driver?.rules ?? [];
  if (res.ruleIndex !== void 0 && rules[res.ruleIndex]?.defaultConfiguration?.level) {
    return rules[res.ruleIndex].defaultConfiguration.level;
  }
  const found = rulesById.get(resolvedRuleId);
  if (found?.defaultConfiguration?.level) return found.defaultConfiguration.level;
  return "warning";
}
function isAcceptedSuppression(res) {
  if (!Array.isArray(res.suppressions) || res.suppressions.length === 0) return false;
  return res.suppressions.some((s) => s && (s.status === void 0 || s.status === "accepted"));
}
function joinUriBase(baseUri, childUri) {
  if (!baseUri) return childUri;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(childUri)) return childUri;
  const cleanBase = baseUri.endsWith("/") ? baseUri : `${baseUri}/`;
  return `${cleanBase}${childUri.replace(/^\/+/, "")}`;
}
function resolveUriWithBaseIds(rawUri, uriBaseId, originalUriBaseIds) {
  if (!uriBaseId || !originalUriBaseIds || typeof originalUriBaseIds !== "object") {
    return rawUri;
  }
  let currentUri = rawUri;
  let currentBaseId = uriBaseId;
  const visited = /* @__PURE__ */ new Set();
  while (currentBaseId && !visited.has(currentBaseId) && Object.hasOwn(originalUriBaseIds, currentBaseId)) {
    visited.add(currentBaseId);
    const entry = originalUriBaseIds[currentBaseId];
    if (entry?.uri) {
      currentUri = joinUriBase(entry.uri, currentUri);
    }
    currentBaseId = entry?.uriBaseId;
  }
  return currentUri;
}
function extractResultInfo(run, res, rulesById) {
  const ploc = res.locations?.[0]?.physicalLocation;
  const rules = run.tool?.driver?.rules ?? [];
  const indexedRule = res.ruleIndex !== void 0 ? rules[res.ruleIndex] : void 0;
  const ruleId = res.ruleId ?? indexedRule?.id ?? "unknown";
  const artLoc = ploc?.artifactLocation;
  const runArtifacts = run.artifacts;
  const indexedArt = !artLoc?.uri && artLoc?.index !== void 0 && Array.isArray(runArtifacts) ? runArtifacts[artLoc.index]?.location : void 0;
  const baseMap = run.originalUriBaseIds;
  const rawUriUnresolved = artLoc?.uri ?? indexedArt?.uri ?? "";
  const effectiveBaseId = artLoc?.uriBaseId ?? indexedArt?.uriBaseId;
  const resolvedRawUri = rawUriUnresolved ? resolveUriWithBaseIds(rawUriUnresolved, effectiveBaseId, baseMap) : "";
  const uri = resolvedRawUri ? normalizeArtifactUri(resolvedRawUri) : "";
  const startLine = typeof ploc?.region?.startLine === "number" && Number.isInteger(ploc.region.startLine) && ploc.region.startLine > 0 ? ploc.region.startLine : 0;
  const messageObj = res.message;
  const messageText = typeof messageObj?.text === "string" ? messageObj.text : typeof messageObj?.id === "string" ? messageObj.id : "";
  const snippet = ploc?.region?.snippet?.text;
  const existingFp = res.partialFingerprints?.primaryLocationLineHash;
  const fingerprint = existingFp ?? computeLineFingerprint({
    lineContent: snippet ?? `${uri}:${messageText}`,
    ruleId
  });
  return {
    toolName: run.tool?.driver?.name ?? "unknown-tool",
    ruleId,
    level: resolveEffectiveLevel(run, res, rulesById, ruleId),
    uri,
    startLine,
    fingerprint,
    message: messageText
  };
}
function createBaselineFromSarif(log, options = {}) {
  const entries = [];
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
        ...info.startLine > 0 ? { startLine: info.startLine } : {},
        message: info.message,
        ...options.justification ? { justification: options.justification } : {},
        ...options.expiresAt ? { expiresAt: options.expiresAt } : {}
      });
    }
  }
  return { version: 1, generator: "sarif-baseline", entries };
}
var IndexedBucket = class {
  byLine = /* @__PURE__ */ new Map();
  byFp = /* @__PURE__ */ new Map();
  add(item) {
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
  matchByLine(remappedLine, headMessage) {
    if (remappedLine <= 0) return void 0;
    const arr = this.byLine.get(remappedLine);
    if (!arr) return void 0;
    for (let i = 0; i < arr.length; i++) {
      const p = arr[i];
      if (!p.matched && (!p.message || p.message === headMessage)) {
        return p;
      }
    }
    return void 0;
  }
  matchByFingerprint(fp) {
    const arr = this.byFp.get(fp);
    if (!arr) return void 0;
    while (arr.length > 0 && arr[0].matched) {
      arr.shift();
    }
    for (let i = 0; i < arr.length; i++) {
      const p = arr[i];
      if (!p.matched) return p;
    }
    return void 0;
  }
};
function compareSarifAgainstBaseline(headLog, options) {
  const today = options.todayIso ?? (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
  const diffDetails = options.unifiedDiff ? parseGitDiffDetails(options.unifiedDiff) : { lineMap: /* @__PURE__ */ new Map(), addedLines: /* @__PURE__ */ new Map(), renames: /* @__PURE__ */ new Map() };
  const hasExplicitBaselineSource = Boolean(options.baseLog || options.baselineDoc);
  const pool = [];
  if (options.baselineDoc) {
    for (const e of options.baselineDoc.entries ?? []) {
      const hasExplicitTool = typeof e.toolName === "string" && e.toolName.length > 0;
      pool.push({
        ruleId: e.ruleId,
        uri: e.uri ? normalizeArtifactUri(e.uri) : "",
        fingerprint: e.fingerprint,
        startLine: e.startLine ?? 0,
        message: e.message ?? "",
        toolName: hasExplicitTool ? e.toolName : "baseline",
        hasExplicitTool,
        level: e.level ?? "warning",
        ...e.expiresAt ? { expiresAt: e.expiresAt } : {},
        matched: false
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
  const report = {
    newFindings: [],
    expiredBaselineFindings: [],
    fixedFindings: [],
    unchangedFindings: [],
    suppressedFindings: []
  };
  const buckets = /* @__PURE__ */ new Map();
  const addPoolToBucket = (key, item) => {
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
        report.suppressedFindings.push({ status: "suppressed", ...info });
        continue;
      }
      if (!hasExplicitBaselineSource) {
        const bState = res.baselineState;
        if (bState === "unchanged") {
          report.unchangedFindings.push({ status: "unchanged", ...info });
          continue;
        }
        if (bState === "absent") {
          report.fixedFindings.push({ status: "fixed", ...info });
          continue;
        }
      }
      const baseLookupUri = diffDetails.renames.get(info.uri) ?? info.uri;
      const remappedLine = remapHeadToBaseLine(info.uri, info.startLine, diffDetails.lineMap, diffDetails.addedLines);
      const primaryBucket = buckets.get(`${info.toolName}\0${info.ruleId}\0${baseLookupUri}`);
      const legacyBucket = buckets.get(`*legacy*\0${info.ruleId}\0${baseLookupUri}`);
      let hit = primaryBucket?.matchByLine(remappedLine, info.message) ?? legacyBucket?.matchByLine(remappedLine, info.message);
      if (!hit) {
        hit = primaryBucket?.matchByFingerprint(info.fingerprint) ?? legacyBucket?.matchByFingerprint(info.fingerprint);
      }
      if (hit) {
        hit.matched = true;
        if (hit.expiresAt && hit.expiresAt < today) {
          report.expiredBaselineFindings.push({
            status: "expiredBaseline",
            ...info,
            expiredOn: hit.expiresAt
          });
        } else {
          report.unchangedFindings.push({ status: "unchanged", ...info });
        }
      } else {
        report.newFindings.push({ status: "new", ...info });
      }
    }
  }
  for (const p of pool) {
    if (!p.matched) {
      report.fixedFindings.push({
        status: "fixed",
        toolName: p.toolName,
        ruleId: p.ruleId,
        level: p.level,
        uri: p.uri,
        startLine: p.startLine,
        fingerprint: p.fingerprint,
        message: p.message
      });
    }
  }
  return report;
}
function escapeMarkdownCell(raw) {
  return raw.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\|/g, "\\|").replace(/`/g, "&#96;").replace(/[\r\n]+/g, " ").trim();
}
function formatDifferentialMarkdown(report) {
  const actionable = [...report.newFindings, ...report.expiredBaselineFindings];
  const lines = [
    STICKY_COMMENT_MARKER,
    "### SARIF Baseline & PR Differential Gate",
    "",
    `- **New findings**: ${report.newFindings.length}`,
    `- **Expired baseline waivers**: ${report.expiredBaselineFindings.length}`,
    `- **Fixed findings**: ${report.fixedFindings.length}`,
    `- **Unchanged baseline findings**: ${report.unchangedFindings.length}`,
    `- **Suppressed findings**: ${report.suppressedFindings.length}`
  ];
  if (actionable.length > 0) {
    lines.push("", "| Status | Level | Rule | Location | Message |", "| :--- | :--- | :--- | :--- | :--- |");
    for (const f of actionable.slice(0, 50)) {
      const tag = f.status === "expiredBaseline" ? `EXPIRED (${escapeMarkdownCell(f.expiredOn ?? "")})` : "NEW";
      const safeUri = escapeMarkdownCell(f.uri);
      const loc = safeUri ? `\`${safeUri}${f.startLine > 0 ? `:${f.startLine}` : ""}\`` : "-";
      const safeLevel = escapeMarkdownCell(String(f.level));
      const safeRule = escapeMarkdownCell(f.ruleId);
      const msg = escapeMarkdownCell(f.message);
      lines.push(`| **${tag}** | \`${safeLevel}\` | \`${safeRule}\` | ${loc} | ${msg} |`);
    }
  }
  return lines.join("\n") + "\n";
}
async function upsertStickyPrComment(options) {
  if (!REPO_SLUG_RE.test(options.repository)) {
    throw new Error(`Invalid GitHub repository slug "${options.repository}"; expected "owner/repo"`);
  }
  if (!Number.isInteger(options.issueNumber) || options.issueNumber < 1) {
    throw new Error(`Invalid pull request issueNumber "${String(options.issueNumber)}"`);
  }
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const api = (options.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const apiParsed = new URL(api);
  const timeoutMs = options.timeoutMs ?? 15e3;
  const headers = {
    Authorization: `Bearer ${options.token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": `sarif-baseline/${SARIF_BASELINE_VERSION}`
  };
  const commentsEndpointUrl = new URL(`${api}/repos/${options.repository}/issues/${options.issueNumber}/comments`);
  const comments = [];
  let nextUrl = `${commentsEndpointUrl.toString()}?per_page=100`;
  let pagesFetched = 0;
  while (nextUrl) {
    if (++pagesFetched > MAX_COMMENT_PAGES) {
      break;
    }
    const listRes = await fetchFn(nextUrl, { headers, signal: AbortSignal.timeout(timeoutMs) });
    if (!listRes.ok) {
      throw new Error(`GitHub list PR comments failed: HTTP ${listRes.status}`);
    }
    const page = await listRes.json();
    if (!Array.isArray(page)) {
      throw new Error("GitHub list PR comments returned non-array JSON payload");
    }
    comments.push(...page);
    const linkHdr = listRes.headers.get("link") ?? "";
    const nextMatch = /<([^>]+)>;\s*rel\s*=\s*"?next"?/i.exec(linkHdr);
    if (!nextMatch) {
      nextUrl = null;
    } else {
      const candidate = new URL(nextMatch[1], api);
      if (candidate.origin !== apiParsed.origin || candidate.pathname !== commentsEndpointUrl.pathname) {
        throw new Error(
          `Refusing to send Authorization header to untrusted Link pagination URL "${candidate.origin}${candidate.pathname}"`
        );
      }
      nextUrl = candidate.toString();
    }
  }
  const existing = comments.find((c) => typeof c?.body === "string" && c.body.includes(STICKY_COMMENT_MARKER));
  if (existing) {
    const patchRes = await fetchFn(
      `${api}/repos/${options.repository}/issues/comments/${existing.id}`,
      {
        method: "PATCH",
        headers,
        body: JSON.stringify({ body: options.markdownBody }),
        signal: AbortSignal.timeout(timeoutMs)
      }
    );
    if (!patchRes.ok) throw new Error(`Failed updating PR comment: HTTP ${patchRes.status}`);
    return { action: "updated", commentId: existing.id };
  }
  const postRes = await fetchFn(
    commentsEndpointUrl.toString(),
    {
      method: "POST",
      headers,
      body: JSON.stringify({ body: options.markdownBody }),
      signal: AbortSignal.timeout(timeoutMs)
    }
  );
  if (!postRes.ok) throw new Error(`Failed creating PR comment: HTTP ${postRes.status}`);
  const created = await postRes.json();
  return { action: "created", commentId: created.id };
}

// src/cli.ts
var RANK = { none: 0, note: 1, warning: 2, error: 3 };
var VALID_LEVELS = /* @__PURE__ */ new Set(["none", "note", "warning", "error"]);
var VALID_FORMATS = /* @__PURE__ */ new Set(["markdown", "json"]);
var ISO_DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
function escapeGhData(s) {
  return s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
function escapeGhProp(s) {
  return escapeGhData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");
}
function isValidIsoDateOnly(val) {
  const m = ISO_DATE_ONLY_RE.exec(val);
  if (!m) return false;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (mo < 1 || mo > 12 || d < 1 || d > 31) return false;
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}
function normalizeArgv(raw) {
  const out = [];
  for (const tok of raw) {
    if (tok.startsWith("-") && tok !== "--" && tok.includes("=")) {
      const eq = tok.indexOf("=");
      out.push(tok.slice(0, eq), tok.slice(eq + 1));
    } else {
      out.push(tok);
    }
  }
  return out;
}
function lookupLevelRank(level, fallback) {
  return Object.hasOwn(RANK, level) ? RANK[level] : fallback;
}
function assertValidSarifLogShape(val, label) {
  if (!val || typeof val !== "object" || Array.isArray(val) || !Array.isArray(val.runs)) {
    throw new Error(`${label} must be a valid SARIF 2.1.0 object with a "runs" array`);
  }
}
function assertValidBaselineDocShape(val, label) {
  if (!val || typeof val !== "object" || Array.isArray(val) || !Array.isArray(val.entries)) {
    throw new Error(`${label} must be a valid sarif-baseline ledger object with an "entries" array`);
  }
}
async function runCli(rawArgv) {
  const argv = normalizeArgv(rawArgv);
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`${SARIF_BASELINE_VERSION}
`);
    return 0;
  }
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help") {
    process.stdout.write(
      [
        "Usage:",
        "  sarif-baseline write <sarif> [-o .sarif-baseline.json] [--expires YYYY-MM-DD] [--justification <text>] [--json]",
        "  sarif-baseline check <head.sarif> [--baseline <.sarif-baseline.json>] [--base <base.sarif>] [--patch <pr.diff>] [--fail-on error|warning|note|none] [--format markdown|json] [--json] [-o <out>] [--annotations] [--pr-comment]",
        "  sarif-baseline --version"
      ].join("\n") + "\n"
    );
    return 0;
  }
  const wantsJson = argv.includes("--json") || argv.some((tok, idx) => tok === "--format" && argv[idx + 1] === "json");
  const emitError = (msg) => {
    if (wantsJson) {
      process.stdout.write(JSON.stringify({ ok: false, error: msg, code: 2 }, null, 2) + "\n");
    } else {
      process.stderr.write(`sarif-baseline error: ${msg}
`);
    }
    return 2;
  };
  try {
    if (cmd === "write") {
      const inPath = argv[1];
      if (!inPath || inPath.startsWith("-")) {
        return emitError("write requires an input <sarif> file path");
      }
      let outPath = ".sarif-baseline.json";
      let expiresAt;
      let justification;
      let asJson = false;
      for (let i = 2; i < argv.length; i++) {
        const a = argv[i];
        const reqNext = (flagName) => {
          if (i + 1 >= argv.length || !argv[i + 1] || argv[i + 1].startsWith("-")) {
            throw new Error(`Flag ${flagName} requires a value`);
          }
          return argv[++i];
        };
        if (a === "-o" || a === "--output") {
          outPath = reqNext(a);
        } else if (a === "--expires") {
          const v = reqNext(a);
          if (!isValidIsoDateOnly(v)) {
            throw new Error(`Invalid --expires date "${v}"; expected valid calendar YYYY-MM-DD`);
          }
          expiresAt = v;
        } else if (a === "--justification") {
          justification = reqNext(a);
        } else if (a === "--json") {
          asJson = true;
        } else {
          throw new Error(`Unknown flag for write: ${a}`);
        }
      }
      const rawLog = JSON.parse(await readFile(inPath, "utf8"));
      assertValidSarifLogShape(rawLog, inPath);
      const doc = createBaselineFromSarif(rawLog, {
        ...expiresAt ? { expiresAt } : {},
        ...justification ? { justification } : {}
      });
      await mkdir(dirname(resolve(outPath)), { recursive: true });
      await writeFile(outPath, JSON.stringify(doc, null, 2) + "\n", "utf8");
      if (asJson) {
        process.stdout.write(
          JSON.stringify({ ok: true, outputPath: outPath, entryCount: doc.entries.length }, null, 2) + "\n"
        );
      }
      return 0;
    }
    if (cmd === "check") {
      const headPath = argv[1];
      if (!headPath || headPath.startsWith("-")) {
        return emitError("check requires an input <head.sarif> file path");
      }
      let basePath = "";
      let ledgerPath = "";
      let patchPath = "";
      let outPath = "";
      let failOn = "error";
      let format = "markdown";
      let annotations = false;
      let prComment = false;
      for (let i = 2; i < argv.length; i++) {
        const a = argv[i];
        const reqNext = (flagName) => {
          if (i + 1 >= argv.length || !argv[i + 1] || argv[i + 1].startsWith("-")) {
            throw new Error(`Flag ${flagName} requires a value`);
          }
          return argv[++i];
        };
        if (a === "--base") {
          basePath = reqNext(a);
        } else if (a === "--baseline") {
          ledgerPath = reqNext(a);
        } else if (a === "--patch") {
          patchPath = reqNext(a);
        } else if (a === "-o" || a === "--output") {
          outPath = reqNext(a);
        } else if (a === "--fail-on") {
          const v = reqNext(a);
          if (!VALID_LEVELS.has(v)) {
            throw new Error(`Invalid --fail-on value: ${v}`);
          }
          failOn = v;
        } else if (a === "--format") {
          const v = reqNext(a);
          if (!VALID_FORMATS.has(v)) {
            throw new Error(`Invalid --format value: ${v}`);
          }
          format = v;
        } else if (a === "--json") {
          format = "json";
        } else if (a === "--annotations") {
          annotations = true;
        } else if (a === "--pr-comment") {
          prComment = true;
        } else {
          throw new Error(`Unknown flag for check: ${a}`);
        }
      }
      if (annotations && format === "json" && !outPath) {
        throw new Error("--annotations with --json requires -o <out> so stdout remains pure JSON");
      }
      const rawHead = JSON.parse(await readFile(headPath, "utf8"));
      assertValidSarifLogShape(rawHead, headPath);
      let baseLog;
      if (basePath) {
        const rawBase = JSON.parse(await readFile(basePath, "utf8"));
        assertValidSarifLogShape(rawBase, basePath);
        baseLog = rawBase;
      }
      let baselineDoc;
      if (ledgerPath) {
        const rawLedger = JSON.parse(await readFile(ledgerPath, "utf8"));
        assertValidBaselineDocShape(rawLedger, ledgerPath);
        baselineDoc = rawLedger;
      }
      const unifiedDiff = patchPath ? await readFile(patchPath, "utf8") : void 0;
      const rep = compareSarifAgainstBaseline(rawHead, {
        ...baseLog ? { baseLog } : {},
        ...baselineDoc ? { baselineDoc } : {},
        ...unifiedDiff ? { unifiedDiff } : {}
      });
      const md = formatDifferentialMarkdown(rep);
      const rendered = format === "json" ? JSON.stringify(rep, null, 2) + "\n" : md;
      if (outPath) {
        await mkdir(dirname(resolve(outPath)), { recursive: true });
        await writeFile(outPath, rendered, "utf8");
      } else {
        process.stdout.write(rendered);
      }
      if (process.env.GITHUB_STEP_SUMMARY) {
        try {
          await appendFile(process.env.GITHUB_STEP_SUMMARY, md, "utf8");
        } catch {
        }
      }
      const actionable = [...rep.newFindings, ...rep.expiredBaselineFindings];
      if (annotations) {
        for (const f of actionable) {
          if (f.level === "none") continue;
          const ghCmd = f.level === "error" ? "error" : f.level === "warning" ? "warning" : "notice";
          const safeTitle = escapeGhProp(f.ruleId);
          const loc = f.uri ? ` file=${escapeGhProp(f.uri)}${f.startLine > 0 ? `,line=${f.startLine}` : ""},title=${safeTitle}` : ` title=${safeTitle}`;
          process.stdout.write(`::${ghCmd}${loc}::${escapeGhData(f.message)}
`);
        }
      }
      if (prComment) {
        if (process.env.GITHUB_TOKEN && process.env.GITHUB_REPOSITORY && process.env.GITHUB_EVENT_PATH) {
          const ev = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, "utf8"));
          if (ev.pull_request?.number) {
            await upsertStickyPrComment({
              repository: process.env.GITHUB_REPOSITORY,
              issueNumber: ev.pull_request.number,
              token: process.env.GITHUB_TOKEN,
              markdownBody: md,
              ...process.env.GITHUB_API_URL ? { apiBaseUrl: process.env.GITHUB_API_URL } : {}
            });
          } else {
            process.stderr.write("sarif-baseline warning: --pr-comment skipped (event payload has no pull_request.number)\n");
          }
        } else {
          process.stderr.write(
            "sarif-baseline warning: --pr-comment skipped (GITHUB_TOKEN, GITHUB_REPOSITORY, or GITHUB_EVENT_PATH missing)\n"
          );
        }
      }
      if (failOn !== "none") {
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
function isMainModule() {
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
export {
  escapeGhData,
  escapeGhProp,
  runCli
};
