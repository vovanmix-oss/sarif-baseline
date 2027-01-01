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
var STICKY_COMMENT_MARKER = "<!-- vovanmix-oss/sarif-baseline -->";
var HUNK_RE = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/;
function parseGitDiffLineMap(patchText) {
  const byFile = /* @__PURE__ */ new Map();
  let curFile = null;
  let oldLn = 0;
  let newLn = 0;
  let inHunk = false;
  for (const raw of patchText.split(/\r?\n/)) {
    if (raw.startsWith("+++ ")) {
      let target = raw.slice(4).trim();
      if (target.startsWith('"') && target.endsWith('"')) {
        target = target.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\");
      }
      target = target.replace(/^b\//, "");
      curFile = target === "/dev/null" ? null : normalizeArtifactUri(target);
      if (curFile && !byFile.has(curFile)) byFile.set(curFile, /* @__PURE__ */ new Map());
      inHunk = false;
      continue;
    }
    if (raw.startsWith("--- ")) {
      inHunk = false;
      continue;
    }
    const hm = HUNK_RE.exec(raw);
    if (hm && curFile) {
      oldLn = Number(hm[1]);
      newLn = Number(hm[2]);
      inHunk = true;
      byFile.get(curFile).set(newLn - 1, oldLn - 1);
      continue;
    }
    if (!inHunk || !curFile || raw.startsWith("\\")) continue;
    const fmap = byFile.get(curFile);
    if (raw.startsWith(" ")) {
      fmap.set(newLn, oldLn);
      oldLn++;
      newLn++;
    } else if (raw.startsWith("-")) {
      oldLn++;
    } else if (raw.startsWith("+")) {
      newLn++;
    }
  }
  const out = /* @__PURE__ */ new Map();
  for (const [f, fmap] of byFile) {
    const anchors = Array.from(fmap.entries()).filter(([nl, ol]) => nl >= 0 && ol >= 0).map(([nl, ol]) => ({ newLine: nl, delta: nl - ol })).sort((a, b) => a.newLine - b.newLine);
    if (anchors.length > 0) out.set(f, anchors);
  }
  return out;
}
function remapHeadToBaseLine(uri, headLine, anchorsMap) {
  const anchors = anchorsMap.get(uri);
  if (!anchors || headLine <= 0) return headLine;
  let delta = 0;
  for (const a of anchors) {
    if (a.newLine <= headLine) delta = a.delta;
    else break;
  }
  return Math.max(1, headLine - delta);
}
function resolveEffectiveLevel(run, res) {
  if (res.level) return res.level;
  if (res.kind === "pass" || res.kind === "notApplicable" || res.kind === "informational") return "none";
  const rules = run.tool.driver.rules ?? [];
  if (res.ruleIndex !== void 0 && rules[res.ruleIndex]?.defaultConfiguration?.level) {
    return rules[res.ruleIndex].defaultConfiguration.level;
  }
  if (res.ruleId) {
    const found = rules.find((r) => r.id === res.ruleId);
    if (found?.defaultConfiguration?.level) return found.defaultConfiguration.level;
  }
  return "warning";
}
function isAcceptedSuppression(res) {
  if (!res.suppressions || res.suppressions.length === 0) return false;
  return res.suppressions.every((s) => s.status === void 0 || s.status === "accepted");
}
function extractResultInfo(run, res) {
  const ploc = res.locations?.[0]?.physicalLocation;
  const rawUri = ploc?.artifactLocation?.uri ?? "";
  const uri = rawUri ? normalizeArtifactUri(rawUri) : "";
  const startLine = ploc?.region?.startLine ?? 0;
  const ruleId = res.ruleId ?? "unknown";
  const snippet = ploc?.region?.snippet?.text;
  const existingFp = res.partialFingerprints?.primaryLocationLineHash;
  const fingerprint = existingFp ?? computeLineFingerprint({
    lineContent: snippet ?? `${uri}:${res.message.text}`,
    ruleId
  });
  return {
    toolName: run.tool.driver.name,
    ruleId,
    level: resolveEffectiveLevel(run, res),
    uri,
    startLine,
    fingerprint,
    message: res.message.text
  };
}
function createBaselineFromSarif(log, options = {}) {
  const entries = [];
  const seen = /* @__PURE__ */ new Set();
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
        ...info.startLine > 0 ? { startLine: info.startLine } : {},
        message: info.message,
        ...options.justification ? { justification: options.justification } : {},
        ...options.expiresAt ? { expiresAt: options.expiresAt } : {}
      });
    }
  }
  return { version: 1, generator: "sarif-baseline", entries };
}
function compareSarifAgainstBaseline(headLog, options) {
  const today = options.todayIso ?? (/* @__PURE__ */ new Date()).toISOString().slice(0, 10);
  const diffMap = options.unifiedDiff ? parseGitDiffLineMap(options.unifiedDiff) : /* @__PURE__ */ new Map();
  const pool = [];
  if (options.baselineDoc) {
    for (const e of options.baselineDoc.entries) {
      pool.push({
        ruleId: e.ruleId,
        uri: e.uri ? normalizeArtifactUri(e.uri) : "",
        fingerprint: e.fingerprint,
        startLine: e.startLine ?? 0,
        message: e.message ?? "",
        toolName: "baseline",
        level: "warning",
        ...e.expiresAt ? { expiresAt: e.expiresAt } : {},
        matched: false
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
  const report = {
    newFindings: [],
    expiredBaselineFindings: [],
    fixedFindings: [],
    unchangedFindings: [],
    suppressedFindings: []
  };
  const poolByRuleUri = /* @__PURE__ */ new Map();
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
        report.suppressedFindings.push({ status: "suppressed", ...info });
        continue;
      }
      const remappedLine = remapHeadToBaseLine(info.uri, info.startLine, diffMap);
      const bucket = poolByRuleUri.get(`${info.ruleId}\0${info.uri}`) ?? [];
      let hit = bucket.find(
        (p) => !p.matched && p.startLine > 0 && p.startLine === remappedLine && (!p.message || p.message === info.message)
      );
      if (!hit) {
        hit = bucket.find((p) => !p.matched && p.fingerprint === info.fingerprint);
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
      const tag = f.status === "expiredBaseline" ? `EXPIRED (${f.expiredOn})` : "NEW";
      const loc = f.uri ? `\`${f.uri}${f.startLine > 0 ? `:${f.startLine}` : ""}\`` : "-";
      const msg = f.message.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
      lines.push(`| **${tag}** | \`${f.level}\` | \`${f.ruleId}\` | ${loc} | ${msg} |`);
    }
  }
  return lines.join("\n") + "\n";
}
async function upsertStickyPrComment(options) {
  const fetchFn = options.fetchImpl ?? globalThis.fetch;
  const api = (options.apiBaseUrl ?? "https://api.github.com").replace(/\/+$/, "");
  const headers = {
    Authorization: `Bearer ${options.token}`,
    Accept: "application/vnd.github+json",
    "Content-Type": "application/json",
    "User-Agent": "sarif-baseline/0.1.0"
  };
  const comments = [];
  let nextUrl = `${api}/repos/${options.repository}/issues/${options.issueNumber}/comments?per_page=100`;
  while (nextUrl) {
    const listRes = await fetchFn(nextUrl, { headers });
    if (!listRes.ok) {
      throw new Error(`GitHub list PR comments failed: HTTP ${listRes.status}`);
    }
    const page = await listRes.json();
    comments.push(...page);
    const linkHdr = listRes.headers.get("link") ?? "";
    const nextMatch = /<([^>]+)>;\s*rel="next"/.exec(linkHdr);
    nextUrl = nextMatch ? nextMatch[1] : null;
  }
  const existing = comments.find((c) => c.body?.includes(STICKY_COMMENT_MARKER));
  if (existing) {
    const patchRes = await fetchFn(
      `${api}/repos/${options.repository}/issues/comments/${existing.id}`,
      {
        method: "PATCH",
        headers,
        body: JSON.stringify({ body: options.markdownBody })
      }
    );
    if (!patchRes.ok) throw new Error(`Failed updating PR comment: HTTP ${patchRes.status}`);
    return { action: "updated", commentId: existing.id };
  }
  const postRes = await fetchFn(
    `${api}/repos/${options.repository}/issues/${options.issueNumber}/comments`,
    {
      method: "POST",
      headers,
      body: JSON.stringify({ body: options.markdownBody })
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
function escapeGh(s) {
  return s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}
async function runCli(argv) {
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help") {
    process.stdout.write(
      [
        "Usage:",
        "  sarif-baseline write <sarif> [-o .sarif-baseline.json] [--expires YYYY-MM-DD] [--justification <text>]",
        "  sarif-baseline check <head.sarif> [--baseline <.sarif-baseline.json>] [--base <base.sarif>] [--patch <pr.diff>] [--fail-on error|warning|note|none] [--format markdown|json] [--json] [-o <out>] [--annotations] [--pr-comment]"
      ].join("\n") + "\n"
    );
    return 0;
  }
  if (cmd === "write") {
    const inPath = argv[1];
    if (!inPath || inPath.startsWith("-")) return 2;
    let outPath = ".sarif-baseline.json";
    let expiresAt;
    let justification;
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === "-o" || a === "--output") {
        if (i + 1 >= argv.length) return 2;
        outPath = argv[++i];
      } else if (a === "--expires") {
        if (i + 1 >= argv.length) return 2;
        expiresAt = argv[++i];
      } else if (a === "--justification") {
        if (i + 1 >= argv.length) return 2;
        justification = argv[++i];
      } else {
        process.stderr.write(`Unknown flag for write: ${a}
`);
        return 2;
      }
    }
    const log = JSON.parse(await readFile(inPath, "utf8"));
    const doc = createBaselineFromSarif(log, {
      ...expiresAt ? { expiresAt } : {},
      ...justification ? { justification } : {}
    });
    await mkdir(dirname(resolve(outPath)), { recursive: true });
    await writeFile(outPath, JSON.stringify(doc, null, 2) + "\n", "utf8");
    return 0;
  }
  if (cmd === "check") {
    const headPath = argv[1];
    if (!headPath || headPath.startsWith("-")) return 2;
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
      const nextVal = () => i + 1 < argv.length ? argv[++i] : null;
      if (a === "--base") {
        const v = nextVal();
        if (!v) return 2;
        basePath = v;
      } else if (a === "--baseline") {
        const v = nextVal();
        if (!v) return 2;
        ledgerPath = v;
      } else if (a === "--patch") {
        const v = nextVal();
        if (!v) return 2;
        patchPath = v;
      } else if (a === "-o" || a === "--output") {
        const v = nextVal();
        if (!v) return 2;
        outPath = v;
      } else if (a === "--fail-on") {
        const v = nextVal();
        if (!v || !VALID_LEVELS.has(v)) {
          process.stderr.write(`Invalid --fail-on value: ${v ?? ""}
`);
          return 2;
        }
        failOn = v;
      } else if (a === "--format") {
        const v = nextVal();
        if (!v || !VALID_FORMATS.has(v)) {
          process.stderr.write(`Invalid --format value: ${v ?? ""}
`);
          return 2;
        }
        format = v;
      } else if (a === "--json") {
        format = "json";
      } else if (a === "--annotations") {
        annotations = true;
      } else if (a === "--pr-comment") {
        prComment = true;
      } else {
        process.stderr.write(`Unknown flag for check: ${a}
`);
        return 2;
      }
    }
    const headLog = JSON.parse(await readFile(headPath, "utf8"));
    const baseLog = basePath ? JSON.parse(await readFile(basePath, "utf8")) : void 0;
    const baselineDoc = ledgerPath ? JSON.parse(await readFile(ledgerPath, "utf8")) : void 0;
    const unifiedDiff = patchPath ? await readFile(patchPath, "utf8") : void 0;
    const rep = compareSarifAgainstBaseline(headLog, {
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
      await appendFile(process.env.GITHUB_STEP_SUMMARY, md, "utf8");
    }
    const actionable = [...rep.newFindings, ...rep.expiredBaselineFindings];
    if (annotations) {
      for (const f of actionable) {
        const ghCmd = f.level === "error" ? "error" : f.level === "warning" ? "warning" : "notice";
        const loc = f.uri ? ` file=${f.uri}${f.startLine > 0 ? `,line=${f.startLine}` : ""},title=${f.ruleId}` : ` title=${f.ruleId}`;
        process.stdout.write(`::${ghCmd}${loc}::${escapeGh(f.message)}
`);
      }
    }
    if (prComment && process.env.GITHUB_TOKEN && process.env.GITHUB_REPOSITORY && process.env.GITHUB_EVENT_PATH) {
      const ev = JSON.parse(await readFile(process.env.GITHUB_EVENT_PATH, "utf8"));
      if (ev.pull_request?.number) {
        await upsertStickyPrComment({
          repository: process.env.GITHUB_REPOSITORY,
          issueNumber: ev.pull_request.number,
          token: process.env.GITHUB_TOKEN,
          markdownBody: md
        });
      }
    }
    if (failOn !== "none") {
      const minRank = RANK[failOn] ?? 3;
      if (actionable.some((f) => (RANK[f.level] ?? 2) >= minRank)) {
        return 1;
      }
    }
    return 0;
  }
  return 2;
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
  runCli(process.argv.slice(2)).then(
    (c) => {
      process.exitCode = c;
    },
    (err) => {
      process.stderr.write(`sarif-baseline error: ${err instanceof Error ? err.message : String(err)}
`);
      process.exitCode = 2;
    }
  );
}
export {
  runCli
};
