import test from 'node:test';
import assert from 'node:assert/strict';
import { MODULES } from './helpers.mjs';

const R = '[REDACTED]';
const V = 'Xq7mW2p9Zv8Q';

/** Each line is checked as text and as a record, and again after a second pass. */
function check(module, cases, options) {
  for (const [input, expected] of cases) {
    const output = module.redactSecrets(input, options);
    assert.equal(output, expected, input);
    assert.equal(module.redactSecrets(output, options), expected, 'second pass of ' + input);
    if (!/[\n\r]/.test(input)) assert.equal(module.sanitizeLogRecord(input, options), expected, 'record of ' + input);
  }
}

for (const [label, module] of MODULES) {
  test(label + ' masks a quoted credential behind an authorization scheme', () => {
    const cases = [];
    for (const scheme of ['Token', 'ApiKey', 'Custom', 'Bearer', 'Basic']) {
      for (const quote of ['"', "'", '\\"']) {
        for (const name of ['Authorization: ', 'proxy-authorization=']) {
          cases.push([name + scheme + ' ' + quote + V + quote + ' x', name + scheme + ' ' + quote + R + quote + ' x']);
        }
      }
    }
    check(module, [
      ...cases,
      ['{"m":"Authorization: Token \\"' + V + '\\"","n":1}', '{"m":"Authorization: Token \\"' + R + '\\"","n":1}'],
      ['Authorization: Token "ab cd"', 'Authorization: Token "' + R + '"'],
      ['Authorization: Custom "id ' + V + '"', 'Authorization: Custom "' + R + '"'],
      ['Authorization: Token "' + V, 'Authorization: Token "' + R],
      ['Bearer "' + V + '"', 'Bearer "' + R + '"'],
      ['Authorization: Bearer [' + V + ']', 'Authorization: Bearer ' + R],
      ['Authorization: Bearer <' + V + '>', 'Authorization: Bearer ' + R]
    ]);
  });

  test(label + ' takes a name behind an authorization scheme for a name', () => {
    check(module, [
      ['Authorization: Token user: ' + V, 'Authorization: Token user: ' + R],
      ['Authorization: Token user = ' + V, 'Authorization: Token user = ' + R],
      ['Authorization: Custom id = ' + V, 'Authorization: Custom id = ' + R],
      ['Authorization: Custom x-id: "' + V + '"', 'Authorization: Custom x-id: "' + R + '"'],
      ["Authorization: Bot sig:'" + V + "', a", "Authorization: Bot sig:'" + R + "', a"],
      ['authorization: id: ' + V, 'authorization: id: ' + R],
      ['Authorization: Token abcdefgh: invalid', 'Authorization: Token ' + R + ' ' + R],
      ['Authorization: Token abc123def: ' + V, 'Authorization: Token ' + R + ' ' + R],
      ['Authorization: abc123def456: invalid', 'Authorization: ' + R + ' invalid']
    ]);
  });

  test(label + ' leaves quoted ordinary words after an authorization name', () => {
    for (const input of [
      'authorization: failed "some message"', "authorization: denied for 'bob'", '{"m":"Authorization: Token ","a":"b"}', '{"m":"Authorization: Custom "}',
      '{"a":"use Bearer ","b":"c"}', 'authorization: TypeError: "x" is undefined', 'authorization: reason: "not allowed"'
    ]) assert.equal(module.redactSecrets(input), input);
  });

  test(label + ' masks a value in brackets without a doubled bracket', () => {
    check(module, [
      ['Authorization: [abc123def456]', 'Authorization: ' + R],
      ['Authorization: [abc123def456], x', 'Authorization: ' + R + ', x'],
      ['Authorization: (abc123def456)', 'Authorization: (' + R + ')'],
      ['Authorization: [Token abc123def456]', 'Authorization: [Token ' + R + ']'],
      ['authorization: ["' + V + '"]', 'authorization: ["' + R + '"]']
    ]);
    check(module, [['Authorization: [abc123def456]', 'Authorization: ***']], { replacement: '***' });
  });
}
