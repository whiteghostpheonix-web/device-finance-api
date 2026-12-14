import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

test('Super Admin repayment review page has valid inline JavaScript and uses the existing admin session', () => {
  const html = readFileSync(new URL('../admin-ui/repayment-requests.html', import.meta.url), 'utf8');
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(match => match[1]);
  assert.ok(scripts.length > 0, 'expected the review page to contain its inline application script');
  for (const source of scripts) new vm.Script(source);
  assert.match(html, /localStorage\.getItem\(["']admin_token["']\)/);
  assert.match(html, /\/api\/admin\/repayment-change-requests/);
  assert.match(html, /\/decision/);
  assert.match(html, /schedule_snapshot_json/);\n  assert.match(html, /function proposedSchedule/);\n  assert.match(html, /Request \\\"approved\\\"/);
});
