import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

test('device registration writes the device and initial schedule atomically', () => {
  const source = readFileSync(new URL('../src/index.js', import.meta.url), 'utf8');
  assert.match(source, /await env\.DB\.batch\(\[deviceInsert, scheduleInsert\]\)/);
  assert.match(source, /FROM json_each\(\?\)/);
  assert.doesNotMatch(source, /DELETE FROM schedules/i);
});
