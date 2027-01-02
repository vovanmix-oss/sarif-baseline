import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'vitest';
import { parseGitDiffLineMap, upsertStickyPrComment } from '../src/index.js';

test('parseGitDiffLineMap unquotes spaces in git diff paths and PR comment pagination follows Link next', async () => {
  const diff = '--- "a/dir with space/app.ts"\n+++ "b/dir with space/app.ts"\n@@ -1,2 +1,3 @@\n+added\n line1\n';
  const map = parseGitDiffLineMap(diff);
  assert.equal(map.has('dir%20with%20space/app.ts') || map.has('dir with space/app.ts'), true);

  let patchedId = 0;
  await upsertStickyPrComment({
    repository: 'org/repo',
    issueNumber: 1,
    token: 'tok',
    markdownBody: '<!-- vovanmix-oss/sarif-baseline -->\nupdated',
    fetchImpl: async (url, init) => {
      const u = String(url);
      if (init?.method === 'PATCH') {
        patchedId = Number(u.split('/').pop());
        return new Response(JSON.stringify({ id: patchedId }), { status: 200 });
      }
      if (u.includes('page=2')) {
        return new Response(JSON.stringify([{ id: 999, body: '<!-- vovanmix-oss/sarif-baseline -->\nold' }]), {
          status: 200,
        });
      }
      return new Response(JSON.stringify([{ id: 1, body: 'unrelated' }]), {
        status: 200,
        headers: { link: '<https://api.github.com/repos/org/repo/issues/1/comments?page=2>; rel="next"' },
      });
    },
  });
  assert.equal(patchedId, 999);
  assert.equal(existsSync(resolve('action/cli.mjs')), true);
});
