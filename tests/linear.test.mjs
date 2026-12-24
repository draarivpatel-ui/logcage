import test from 'node:test';
import assert from 'node:assert/strict';
import { esm } from './helpers.mjs';

const SIZE = 1024 * 1024;
const TOKEN = 'ghp_' + 'a1B2'.repeat(9);

for (const [name, unit] of Object.entries({
  codes: '\x1b[31m', 'half codes': '\x1b[', 'open links': '\x1b]8;;', backslashes: '\\', 'written line breaks': '\\n',
  'codes and separators': '\x1b[m_', headers: 'authorization: x\n'
})) {
  test('1 MB of ' + name + ' is read in linear time and hides no secret', () => {
    const input = unit.repeat(Math.ceil(SIZE / unit.length)).slice(0, SIZE) + ' ' + TOKEN;
    const start = process.hrtime.bigint();
    const output = esm.redactSecrets(input);
    const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
    assert.equal(output.includes('a1B2'), false);
    // About a second on a laptop. A quadratic scan would need many minutes.
    assert.ok(elapsedMs < 30000, elapsedMs + ' ms');
  });
}
