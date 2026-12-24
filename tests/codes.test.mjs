import test from 'node:test';
import assert from 'node:assert/strict';
import { MODULES, fixedNow, syntheticVendorSecrets } from './helpers.mjs';

const E = '\x1b';
const PART = 'a1B2';
const TOKEN = 'ghp_' + PART.repeat(9);
const LONG = PART.repeat(8);
const R = '[REDACTED]';
const EXTRA = 'zz-' + LONG;

const SECRETS = {
  github: TOKEN,
  jwt: 'eyJ' + PART.repeat(5) + '.' + PART.repeat(6) + '.' + PART.repeat(8),
  anthropic: 'sk-ant-' + PART.repeat(10),
  google: 'AIza' + PART.repeat(8) + 'a1B',
  bearer: 'Bearer ' + LONG,
  basic: 'Authorization: Basic ' + LONG + '==',
  password: 'password=' + PART.repeat(3),
  json: '"api_key":"' + LONG + '"',
  cookie: 'Cookie: sid=' + LONG,
  url: 'https://user:' + LONG + '@example.test/x',
  digest: 'Proxy-Authorization: Digest username="u", response="' + LONG + '"',
  pem: '-----BEGIN RSA PRIVATE KEY-----\n' + LONG + '\n-----END RSA PRIVATE KEY-----',
  caller: EXTRA
};

const CODES = {
  colour: E + '[31m', reset: E + '[0m', short: E + '[m', rgb: E + '[38;2;255;100;0m', clear: E + '[K',
  cursor: E + '[2A', position: E + '[12;40H', shape: E + '[0 q', charset: E + '(B', save: E + '7', escape: E,
  colour8bit: '\x9b32m', link: E + ']8;;https://e.test/' + E + '\\', linkBel: E + ']8;;https://e.test/\x07',
  title: E + ']0;title\x07', link8bit: '\x9d8;;https://e.test\x9c', device: E + 'Pq#0' + E + '\\',
  zeroWidth: '\u200b', bom: '\ufeff', softHyphen: '\u00ad', bidi: '\u202e', nul: '\0', backspace: '\b',
  tag: '\u{e0041}', filler: '\u3164', joiner: '\u034f', loneSurrogate: '\ud800', writtenColour: '\\u001b[32m', writtenHex: '\\x1b[1;31m',
  writtenOctal: '\\033[0m', writtenTwice: '\\\\u001b[0m', caret: '^[[32m', withoutEscape: '[32m',
  several: E + '[1m\u200b\x9b0m', halfStart: E + '[', halfLink: E + ']8;;'
};

const BREAKS = {
  n: '\\n', t: '\\t', r: '\\r', rn: '\\r\\n', twice: '\\\\n', unicode: '\\u000a', newline: '\n', crlf: '\r\n', tab: '\t', percent: '%0A'
};

function outputs(module, input) {
  const options = { extraSecrets: [EXTRA] };
  const guard = module.createLogCage(options);
  const lines = [];
  guard.wrapConsole({ log: (...args) => lines.push(...args) }).log(input);
  return [
    module.redactSecrets(input, options),
    guard.redact(input),
    module.sanitizeLogLine(module.redactSecrets(input, options)),
    module.sanitizeLogRecord(input, options),
    module.sanitizeLogRecord(input, { ...options, mode: 'strip' }),
    module.sanitizeLogRecord(input, { ...options, maxLength: 40 }),
    module.formatSafeJsonLog('info', input, { list: [input] }, { ...options, timestamp: fixedNow() }),
    lines[0]
  ];
}

function assertHidden(module, input) {
  for (const output of outputs(module, input)) {
    assert.equal(output.includes(PART), false, JSON.stringify(input) + ' gave ' + JSON.stringify(output));
  }
}

for (const [label, module] of MODULES) {
  for (const [name, code] of Object.entries(CODES)) {
    test(label + ' masks secrets around code ' + name, () => {
      for (const secret of Object.values(SECRETS)) {
        assertHidden(module, 'x\n' + code + secret + ' y');
        assertHidden(module, 'INFO' + code + secret + code + ' y');
        for (const share of [0.3, 0.7]) {
          const at = Math.floor(secret.length * share);
          assertHidden(module, 'x ' + secret.slice(0, at) + code + secret.slice(at) + code + ' y');
          assertHidden(module, 'INFO' + code + secret.slice(0, at) + code + secret.slice(at) + ' y');
        }
      }
    });
  }

  for (const [name, text] of Object.entries(BREAKS)) {
    test(label + ' masks secrets after line break or tab ' + name, () => {
      for (const secret of Object.values(SECRETS)) {
        assertHidden(module, 'first' + text + secret);
        assertHidden(module, '{"msg":"first' + text + secret);
      }
    });
  }

  test(label + ' masks every vendor token between codes', () => {
    for (const token of Object.values(syntheticVendorSecrets())) {
      const half = Math.floor(token.length / 2);
      const input = 'INFO' + E + '[32m' + token.slice(0, half) + E + '[1m' + token.slice(half) + E + '[0mERROR';
      assert.equal(module.redactSecrets(input).includes(token.slice(half)), false, input);
      assert.equal(module.redactSecrets('x\\n' + token), 'x\\n' + R);
    }
  });

  test(label + ' keeps codes and line breaks around a mask', () => {
    const cases = [
      ['x\n' + E + '[32m' + TOKEN + E + '[0m y', 'x\n' + E + '[32m' + R + E + '[0m y'],
      [TOKEN.slice(0, 28) + E + '[31m' + TOKEN.slice(28), R],
      ['x\npassword=' + E + '[31m' + LONG + E + '[0m\nnext', 'x\npassword=' + E + '[31m' + R + E + '[0m\nnext'],
      [E + '[1mCookie:' + E + '[0m id=' + LONG + '\nnext', E + '[1mCookie:' + E + '[0m ' + R + '\nnext'],
      ['INFO\x9b0m' + TOKEN + '\x9b0m.', 'INFO\x9b0m' + R + '\x9b0m.'],
      [E + ']8;;https://e.test' + E + '\\' + TOKEN + E + ']8;;' + E + '\\', E + ']8;;https://e.test' + E + '\\' + R + E + ']8;;' + E + '\\'],
      [E + ']8;;https://u:' + LONG + '@e.test' + E + '\\link' + E + ']8;;' + E + '\\', E + ']8;;https://' + R + '@e.test' + E + '\\link' + E + ']8;;' + E + '\\'],
      ['"\\u001b[32m' + TOKEN + '\\u001b[0m"', '"\\u001b[32m' + R + '\\u001b[0m"'],
      ['x ' + E + '[31' + TOKEN, 'x ' + R],
      ['a\\npassword=' + LONG + ' b', 'a\\npassword=' + R + ' b'],
      ['{"msg":"a\\npassword=\\"' + PART + ' ' + PART + '\\"","n":1}', '{"msg":"a\\npassword=\\"' + R + '\\"","n":1}']
    ];
    for (const [input, expected] of cases) assert.equal(module.redactSecrets(input), expected);
  });

  test(label + ' leaves ordinary coloured text as it was', () => {
    const cases = [
      [E + '[32mINFO' + E + '[0m user bob logged in\n', 'INFO user bob logged in\\n', 'INFO user bob logged in'],
      ['\x9b1mDone\x9b0m in 5s', 'Done in 5s', 'Done in 5s'],
      [E + ']8;;https://e.test/a?b=1' + E + '\\docs' + E + ']8;;' + E + '\\ \u2714\ufe0f ok', 'docs \u2714\\ufe0f ok', 'docs \u2714 ok'],
      ['50%\r100%' + E + '[K', '50%\\r100%', '50%100%'],
      ['C:\\new\\temp\\notes.txt [31m', 'C:\\new\\temp\\notes.txt [31m', 'C:\\new\\temp\\notes.txt [31m'],
      ['zero\u200bwidth \\u001b[1mbold\\u001b[0m', 'zero\\u200bwidth \\u001b[1mbold\\u001b[0m', 'zerowidth \\u001b[1mbold\\u001b[0m'],
      ['half ' + E + '[31', 'half ', 'half ']
    ];
    for (const [input, escaped, stripped] of cases) {
      assert.equal(module.redactSecrets(input), input);
      assert.equal(module.sanitizeLogRecord(input), escaped);
      assert.equal(module.sanitizeLogRecord(input, { mode: 'strip' }), stripped);
      assert.equal(module.sanitizeLogLine(input), escaped);
      assert.equal(module.sanitizeLogLine(input, { mode: 'strip' }), stripped);
    }
  });

  test(label + ' masks other authorization schemes', () => {
    const cases = [
      ['Authorization: Digest username="bob", response="' + LONG + '"\nHost: a', 'Authorization: Digest ' + R + '\nHost: a'],
      ['Proxy-Authorization: Digest username="A\\nb", response="' + LONG + '"', 'Proxy-Authorization: Digest ' + R],
      ['proxy-authorization: digest username=\\"b\\", response=\\"' + LONG + '\\"\\r\\nHost: a', 'proxy-authorization: digest ' + R + '\\r\\nHost: a'],
      ['Proxy-Authorization: Token ' + PART, 'Proxy-Authorization: Token ' + R],
      ['Proxy-Authorization: Bearer ' + PART, 'Proxy-Authorization: Bearer ' + R],
      ['Authorization: Negotiate ' + LONG, 'Authorization: Negotiate ' + R],
      ['Authorization: AWS4-HMAC-SHA256 Credential=' + PART + '/x, Signature=' + LONG, 'Authorization: AWS4-HMAC-SHA256 ' + R],
      ['Authorization: OAuth oauth_token="' + PART + '"', 'Authorization: OAuth ' + R],
      ['Authorization: Custom id="' + PART + '"', 'Authorization: Custom ' + R],
      ['Authorization: ' + LONG, 'Authorization: ' + R],
      ['"proxy-authorization":"Digest username=\\"b\\", response=\\"' + LONG + '\\"","a":1', '"proxy-authorization":"Digest ' + R + '","a":1'],
      ['{\\"authorization\\":\\"Bearer ' + PART + '\\"}', '{\\"authorization\\":\\"Bearer ' + R + '\\"}']
    ];
    for (const [input, expected] of cases) {
      assert.equal(module.redactSecrets(input), expected);
      assert.equal(module.sanitizeLogRecord(input).includes(PART), false);
    }
    for (const prose of ['authorization: required for this page', 'The authorization header is missing', 'Authorization failed: try again']) {
      assert.equal(module.redactSecrets(prose), prose);
    }
  });

  test(label + ' keeps text after a masked Digest header in a record', () => {
    assert.equal(
      module.sanitizeLogRecord('Authorization: Digest username="b", response="' + LONG + '"\nuser=bob done'),
      'Authorization: Digest ' + R + '\\nuser=bob done'
    );
  });

  test(label + ' keeps the lines after a masked cookie header in a record', () => {
    for (const mode of ['escape', 'strip']) {
      const lineBreak = mode === 'escape' ? '\\n' : '';
      assert.equal(
        module.sanitizeLogRecord('GET /\n\tCookie: sid=' + LONG + '\nHost: a', { mode }),
        'GET /' + (mode === 'escape' ? '\\n\\t' : '') + 'Cookie: ' + R + lineBreak + (mode === 'escape' ? 'Host: a' : '')
      );
    }
    assert.equal(module.redactSecrets('Cookie: sid=1\\nb=' + LONG), 'Cookie: ' + R);
  });

  test(label + ' does not bring back text after an open code', () => {
    for (const start of ['\x9d', E + ']', E + 'P']) {
      assert.equal(module.sanitizeLogRecord('a ' + start + TOKEN + ' hidden'), 'a ');
      assert.equal(module.sanitizeLogRecord('a ' + TOKEN.slice(0, 26) + start + TOKEN.slice(26) + ' hidden'), 'a ' + R);
      assert.equal(module.sanitizeLogLine('a ' + start + 'b hidden'), 'a ');
    }
    assert.equal(module.sanitizeLogRecord('a ' + E + '[31' + TOKEN + ' b'), 'a ' + R + ' b');
  });

  test(label + ' finds sensitive key names that hold codes', () => {
    for (const key of [E + '[31mpass\u200bword' + E + '[0m', '\\u001b[31mpassword', 'pass' + E + '[1mword\u200b']) {
      for (const mode of ['escape', 'strip']) {
        assert.equal(JSON.stringify(module.sanitizeLogRecord({ [key]: PART }, { mode })).includes(PART), false, key);
        assert.equal(JSON.stringify(module.sanitizeLogRecord(new Map([[key, PART]]), { mode })).includes(PART), false, key);
      }
    }
    const nested = { ['us\u200ber' + E + '[0m']: PART };
    assert.equal(JSON.stringify(module.sanitizeLogRecord(nested, { redactPaths: ['user'] })).includes(PART), false);
  });

  test(label + ' finds caller secrets that hold invisible characters', () => {
    const secret = 'my\u200bown' + PART + '\tvalue';
    for (const input of ['x' + E + '[1m' + secret, secret.slice(0, 8) + E + '[1m' + secret.slice(8), secret.replace('\u200b', '')]) {
      assert.equal(module.redactSecrets(input, { extraSecrets: [secret] }).includes(PART), false, JSON.stringify(input));
    }
    // What is left of this secret without the invisible characters would match everywhere.
    assert.equal(module.redactSecrets('banana\u200b', { extraSecrets: ['a\u200b'] }), 'banan' + R);
  });

  test(label + ' masks caller secrets that overlap in the text', () => {
    assert.equal(module.redactSecrets('x 1-one-two-three y', { extraSecrets: ['1-one-two', 'two-three'] }), 'x ' + R + ' y');
    assert.equal(module.redactSecrets('password=1-onex two', { extraSecrets: ['x two'] }), 'password=' + R);
  });

  test(label + ' masks optional PII behind codes', () => {
    const pii = { email: true, luhnCard: true, ssn: true, ipv4: true };
    const card = '4111 1111 1111 1111';
    const input = 'card' + E + '[1m' + card + E + '[0m\\nssn' + E + '[1m123-45-6789 ip\\t10.0.0.7 b' + E + '[1mob@example.test';
    const output = module.redactSecrets(input, { pii });
    for (const value of ['4111', '6789', '10.0', 'example']) assert.equal(output.includes(value), false, output);
  });

  test(label + ' inserts a replacement with dollar signs as it is', () => {
    assert.equal(module.redactSecrets(E + '[1m' + TOKEN, { replacement: '<$&>' }), E + '[1m<$&>');
    assert.equal(module.redactSecrets(TOKEN, { replacement: '<$&>' }), '<$&>');
  });
}
