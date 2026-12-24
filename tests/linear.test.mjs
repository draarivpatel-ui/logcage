import test from 'node:test';
import assert from 'node:assert/strict';
import { esm } from './helpers.mjs';

const SIZE = 1024 * 1024;
const TOKEN = 'ghp_' + 'a1B2'.repeat(9);

for (const [name, unit, first = ''] of [
  ['codes', '\x1b[31m'], ['half codes', '\x1b['], ['open links', '\x1b]8;;'], ['backslashes', '\\'], ['written line breaks', '\\n'],
  ['codes and separators', '\x1b[m_'], ['headers', 'authorization: x\n'], ['signs in a header', ':', 'authorization: '],
  ['key names in a header', 'token=', 'authorization: Token '], ['masks in a header', ':[REDACTED]x ', 'authorization: '],
  ['headers in one line', 'authorization: digest '], ['headers without a value', 'authorization: '],
  ['headers in one word', 'authorization='], ['key names without a value', 'token: '], ['quoted headers in one line', 'authorization="x" '],
  ['quoted key names', 'password\\":\\"token":'], ['names in a header', 'a=', 'authorization: Token '], ['names in a row', 'a1b2c3d4: ', 'authorization: Token '],
  ['quoted credentials in a header', 'authorization: Token \'a" '], ['headers with names', 'authorization: ab = '], ['open brackets in a header', 'authorization: ['],
  ['signs in a Bearer token', 'a!', 'Bearer '], ['encoded signs', 'token%3Dx%26'], ['line breaks behind names', 'token:\\n'], ['longer names', 'a_token'], ['longer names in the shell form', '${a_token:-x}'], ['longer names with a placeholder', 'a_token=<b>'], ['longer names in a row', '_s_t_o_k_e_n'], ['folded parameters', 'a=b,\n ', 'authorization: Digest ']
]) {
  test('1 MB of ' + name + ' is read in linear time and hides no secret', () => {
    const input = first + unit.repeat(Math.ceil(SIZE / unit.length)).slice(0, SIZE) + ' ' + TOKEN;
    const start = process.hrtime.bigint();
    const output = esm.redactSecrets(input);
    const elapsedMs = Number(process.hrtime.bigint() - start) / 1e6;
    assert.equal(output.includes('a1B2'), false);
    // About a second on a laptop. A quadratic scan would need many minutes.
    assert.ok(elapsedMs < 30000, elapsedMs + ' ms');
  });
}

test('many values in single quotes take about as long as in double quotes', () => {
  const time = (unit) => {
    const input = unit.repeat(400000);
    return Math.min(...[0, 1].map(() => {
      const start = process.hrtime.bigint();
      esm.redactSecrets(input);
      return Number(process.hrtime.bigint() - start) / 1e6;
    }));
  };
  const [single, double] = [time("password=\\'"), time('password=\\"')];
  assert.ok(single < 4 * double, single + ' ms and ' + double + ' ms');
});

test('values in quotes with more and more backslashes do not read the text again and again', () => {
  const time = (level) => {
    let input = '';
    for (let count = 1; input.length < 4e6; count += 1) input += 'password=' + '\\'.repeat(level(count)) + "' ";
    return Math.min(...[0, 1].map(() => {
      const start = process.hrtime.bigint();
      esm.redactSecrets(input);
      return Number(process.hrtime.bigint() - start) / 1e6;
    }));
  };
  const [growing, equal] = [time((count) => count), time(() => 1400)];
  assert.ok(growing < 5 * equal + 500, growing + ' ms and ' + equal + ' ms');
});
