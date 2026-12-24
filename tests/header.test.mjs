import test from 'node:test';
import assert from 'node:assert/strict';
import { MODULES } from './helpers.mjs';

const E = '\x1b';
const R = '[REDACTED]';
const V = 'Kq7mXw2p';
const LONG = 'Kq7m'.repeat(8);
const BOTH = [{ mode: 'escape' }, { mode: 'strip' }];

/** The text itself, then as a record and as a record field, in both modes. */
function outputs(module, input) {
  return [
    module.redactSecrets(input),
    ...BOTH.flatMap((options) => [module.sanitizeLogRecord(input, options), module.sanitizeLogRecord({ a: [input] }, options).a[0]])
  ];
}

// Each line was masked by 1.0.1. The value must stay masked, whatever stands between it and the header name.
const KEYS_AFTER_HEADER = [
  ['check authorization: password: ' + V, 'check authorization: password: ' + R],
  ['Failed authorization: api_key: ' + V, 'Failed authorization: api_key: ' + R],
  ['authorization: client_secret: ' + V, 'authorization: client_secret: ' + R],
  ['authorization: access_token: ' + V, 'authorization: access_token: ' + R],
  ['authorization: refresh_token: ' + V, 'authorization: refresh_token: ' + R],
  ['authorization: session_id: ' + V, 'authorization: session_id: ' + R],
  ['authorization: private_key: ' + V, 'authorization: private_key: ' + R],
  ['authorization: token = ' + V, 'authorization: token = ' + R],
  ['Authorization: Bot token: ' + V, 'Authorization: Bot token: ' + R],
  ['Failed authorization: set-cookie: sid=' + V, 'Failed authorization: set-cookie: ' + R],
  ['headers: {authorization: "token": "' + V + '"}', 'headers: {authorization: "token": "' + R + '"}'],
  ['authorization: ssn:=1 access_token = ' + V, 'authorization: ssn:=[REDACTED] access_token = ' + R],
  ['authorization: Bearer token: ' + V, 'authorization: Bearer [REDACTED]: ' + R],
  ['Bearer client_secret: ' + V, 'Bearer [REDACTED]: ' + R],
  ['authorization => token => ' + V, null],
  ['{"password\\":\\"a b token":"' + V + '"}', '{"password\\":\\"' + R + '":"' + R + '"}'],
  ['authorization: x-api-key = ' + V, 'authorization: x-api-key = ' + R],
  ['secret="token": ' + V, 'secret="' + R + '": ' + R],
  ['{"Cookie\\":\\"a session_id\\"b-token":"' + V + '"}', null],
  ['token: password: ' + V, 'token: ' + R + ' ' + R],
  ['token=password = ' + V, 'token=' + R + ' = ' + R],
  ['passwd=>api_key: ' + V, 'passwd=>' + R + ' ' + R],
  ['Proxy-Authorization: Token api_key=' + V, null],
  ['authorization: Digest password="' + V + ' ' + V + '"', null],
  ['authorization="secret": \'' + V + '\'', null]
];

const REAL_CREDENTIALS = [
  LONG, V, 'abcdefgh1', 'abcdefgh==', 'abcdefgh=', 'token=Kq7m&x=Kq7mXw', 'user:password', 'abc_defghij', 'abcdefghijklmnopqrstuvwxyz', 'correct-horse-battery-staple',
  'one-two-three', 'k3y-value', 'role-based1', 'AbCd-EfGhIj', 'a.b.c/defgh', 'abcdefgh.ijklmnop', '$apr1$xyz', 'Forbidden!x', 'x-Kq7m-aaaa.', 'Kq7mXw2p-token', 'my-prod-secret', 'Kq7mXw2p=>x-api-key', LONG + '-password'
];

const ORDINARY = [
  'authorization: role-based', 'authorization: required.', 'authorization: Forbidden!', '401 missing authorization: see-docs',
  '(authorization: required)', 'authorization: Not-found, try again', 'authorization: permitted?', 'authorization: disabled;',
  'Error in authorization: TypeError: x is undefined', 'authorization: AccessDeniedException: no role',
  'const authorization = req.headers.authorization;', 'authorization = request.headers.authorization', 'authorization: config.auth.header,',
  'authorization = getAuthorization();', 'const authorization = await loadHeader();', 'authorization: enabled', 'authorization: check failed: role-based'
];

for (const [label, module] of MODULES) {
  test(label + ' masks a key and its value after an authorization name', () => {
    for (const [input, expected] of KEYS_AFTER_HEADER) {
      if (expected) assert.equal(module.redactSecrets(input), expected);
      for (const output of outputs(module, input)) assert.equal(output.includes(V), false, input + ' gave ' + output);
      if (expected) for (const output of outputs(module, input)) assert.equal(output, expected);
    }
  });

  test(label + ' masks a key after an authorization name in coloured and nested text', () => {
    for (const [input] of KEYS_AFTER_HEADER) {
      for (const text of ['x\n' + E + '[31m' + input + E + '[0m', input.replace(V, E + '[1m' + V), 'x\\n' + input, JSON.stringify({ msg: input })]) {
        for (const output of outputs(module, text)) assert.equal(output.includes(V), false, JSON.stringify(text) + ' gave ' + output);
      }
    }
  });

  test(label + ' gives the same text when it masks twice', () => {
    const inputs = [
      'Authorization: abc123def456', 'Authorization: [abc123def456]', 'Authorization: (abc123def456)', 'authorization=' + LONG, 'Authorization: ' + R, 'Authorization: ' + R + ' x',
      'Authorization: Token ' + V, 'Authorization: Custom ' + LONG, 'Proxy-Authorization: Digest username="u", response="' + V + '"',
      '{"authorization":"' + V + '"}', 'authorization: ["' + LONG + '"]', 'Authorization: Bearer ' + V, 'Authorization: "Basic ' + V + '"',
      ...KEYS_AFTER_HEADER.map(([input]) => input), ...ORDINARY
    ];
    for (const options of [{}, { replacement: '<hidden>' }, { replacement: '***' }, { replacement: '[a mask, 8 long]' }]) {
      for (const input of inputs) {
        const once = module.redactSecrets(input, options);
        if (options.replacement !== '[a mask, 8 long]' || /^authorization: (?:[[(]?abc|Custom)/i.test(input)) assert.equal(module.redactSecrets(once, options), once, input);
        for (const mode of ['escape', 'strip']) {
          const record = module.sanitizeLogRecord(input, { ...options, mode });
          if (options.replacement === undefined) assert.equal(record, once, input);
          assert.equal(record.includes('[['), input.includes('[') && once.includes('[['), record);
        }
      }
    }
    assert.equal(module.sanitizeLogRecord('Authorization: abc123def456'), 'Authorization: ' + R);
    assert.equal(module.sanitizeLogRecord('Authorization: [abc123def456'), 'Authorization: [' + R);
  });

  test(label + ' leaves ordinary words after an authorization name', () => {
    assert.equal(module.redactSecrets(module.redactSecrets('{"m":"token=' + V + '&x \\"q\\""}')), '{"m":"token=' + R + '&x \\"q\\""}');
    for (const input of ORDINARY) for (const output of outputs(module, input)) assert.equal(output, input);
  });

  test(label + ' does not count a terminal code as part of a header value', () => {
    const link = E + ']8;;https://e.test' + E + '\\authorization=enabled' + E + ']8;;' + E + '\\';
    const coloured = [
      'authorization: enabled' + E + '[0m', E + '[31mauthorization: ' + E + '[1mrequired' + E + '[0m.', 'authorization: enabled\x9b0m',
      'authorization: enabled\\u001b[0m', 'authorization: enabled[0m', 'authorization: enabled^[[0m', 'authorization: role-based' + E + '[39;49m', 'authorization: enabled\u200b', link
    ];
    for (const input of coloured) assert.equal(module.redactSecrets(input), input);
    const closed = E + ']8;;https://e.test' + E + '\\Authorization: Bearer' + E + ']8;;' + E + '\\';
    assert.equal(module.redactSecrets(closed), closed);
    assert.equal(module.sanitizeLogRecord(link), 'authorization=enabled');
    assert.equal(module.sanitizeLogRecord(coloured[0]), 'authorization: enabled');
    assert.equal(module.redactSecrets('authorization: ' + LONG + E + '[0m'), 'authorization: ' + R + E + '[0m');
    assert.equal(module.redactSecrets('authorization: Kq' + E + '[1m7mXw2p' + E + '[0m'), 'authorization: ' + R + E + '[0m');
  });

  test(label + ' still masks a real credential after an authorization name', () => {
    for (const credential of REAL_CREDENTIALS) {
      for (const name of ['Authorization: ', 'proxy-authorization=', 'Authorization: Custom ', 'authorization: x-label: ']) {
        for (const output of outputs(module, name + credential)) {
          assert.equal(output.includes(credential), false, name + credential + ' gave ' + output);
          assert.equal(output.endsWith(R) || output.endsWith(R + '.'), true, output);
        }
      }
    }
    assert.equal(module.redactSecrets('{"authorization":"Kq7m-Xw2p x1"}'), '{"authorization":"' + R + '"}');
    assert.equal(module.redactSecrets('Authorization: Kq7m-Xw2p Kq7m-Xw3p'), 'Authorization: ' + R + ' ' + R);
    assert.equal(module.redactSecrets('authorization: Kq7mXw2p-token = ' + V), 'authorization: ' + R + ' = ' + R);
    const several = [
      ['authorization: failed; proxy-authorization: ' + LONG, 'authorization: failed; proxy-authorization: ' + R],
      ['authorization: ' + V + ' authorization=' + LONG + ' x', 'authorization: ' + R + ' authorization=' + R + ' x'],
      ['authorization: id/authorization = ' + V, 'authorization: ' + R + ' = ' + R],
      ['authorization: digest, proxy-authorization: Digest realm=a, response=' + V, 'authorization: digest, proxy-authorization: Digest ' + R],
      ['"authorization":"authorization":"' + V + '"', '"authorization":"' + R + '":"' + R + '"'],
      ['{"authorization":"Token ab cd","a":1}', '{"authorization":"Token ' + R + '","a":1}'],
      ['{"authorization":"Custom ab, cd ' + LONG + '"}', '{"authorization":"Custom ' + R + '"}'],
      ['{"authorization":"OAuth abcdef"}', '{"authorization":"OAuth ' + R + '"}']
    ];
    for (const [input, expected] of several) for (const output of outputs(module, input)) assert.equal(output, expected);
    for (const input of ['Authorization: Token abcdefgh', 'Authorization: ApiKey role-based', '{"authorization":"required."}', 'Authorization: Digest realm=a, response=see-docs']) {
      assert.equal(module.redactSecrets(input).includes(R), true, input);
    }
  });
}
