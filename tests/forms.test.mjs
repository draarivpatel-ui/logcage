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

  test(label + ' masks a Bearer token that holds other signs', () => {
    check(module, [
      ['Authorization: Bearer 12|' + V + ' x', 'Authorization: Bearer ' + R + ' x'],
      ['Bearer 12|' + V + ', x', 'Bearer ' + R + ', x'],
      ['Authorization: Bearer "12|' + V + '"', 'Authorization: Bearer "' + R + '"'],
      ['Bearer "12|' + V + '"', 'Bearer "' + R + '"'],
      ['Authorization: Basic a!b$c)d', 'Authorization: Basic ' + R],
      ['(Authorization: Bearer ' + V + ').', '(Authorization: Bearer ' + R + ').']
    ]);
    assert.equal(module.redactSecrets('-H "Authorization: JWT ' + V + '" https://a.test/v5/profile/'), '-H "Authorization: JWT ' + R + '" https://a.test/v5/profile/');
    for (const input of ['[basic setup](https://a.test/docs/8/basic-setup)', 'Authorization: Bearer <token>`, or `x`', 'Basic auth(user) is on', 'bearer of: news', 'Basic auth(s)']) assert.equal(module.redactSecrets(input), input);
  });

  test(label + ' takes a name behind an authorization scheme for a name', () => {
    check(module, [
      ['Authorization: Token user: ' + V, 'Authorization: Token ' + R + ' ' + R],
      ['Authorization: Token user = ' + V, 'Authorization: Token ' + R + ' = ' + R],
      ['Authorization: Custom id = ' + V, 'Authorization: Custom id = ' + R],
      ['Authorization: Custom x-id: "' + V + '"', 'Authorization: Custom x-id: "' + R + '"'],
      ["Authorization: Bot sig:'" + V + "', a", "Authorization: Bot " + R + "'" + R + "', a"],
      ['authorization: id: ' + V, 'authorization: id: ' + R],
      ['Authorization: Token abcdefgh: invalid', 'Authorization: Token ' + R + ' invalid'],
      ['Authorization: Token abc123def: ' + V, 'Authorization: Token ' + R + ' ' + R],
      ['Authorization: abc123def456: invalid', 'Authorization: ' + R + ' invalid']
    ]);
  });

  test(label + ' leaves quoted ordinary words after an authorization name', () => {
    for (const input of [
      'authorization: failed "some message"', 'Authorization: Bearer $GH_TOKEN', 'Authorization: Basic ${header}', "authorization: denied for 'bob'", '{"m":"Authorization: Token ","a":"b"}', '{"m":"Authorization: Custom "}',
      '{"a":"use Bearer ","b":"c"}', 'authorization: TypeError: "x" is undefined', 'authorization: reason: "not allowed"'
    ]) assert.equal(module.redactSecrets(input), input);
  });

  test(label + ' knows the signs of other languages', () => {
    check(module, [
      ['{"password"=>"' + V + '", "a"=>1}', '{"password"=' + R + '"' + R + '", "a"=>1}'],
      ['{:password=>"' + V + ' x"}', '{:password=' + R + '"' + R + '"}'],
      ['[password] => ' + V, '[password] => ' + R],
      ['password := "' + V + ' x"', 'password :' + R + ' "' + R + '"'],
      ["{b'password': b'" + V + " x'}", "{b'password': " + R + "'" + R + "'}"],
      ['{"password": ["' + V + '", "a b"], "n": 1}', '{"password": ' + R + '"' + R + '", "' + R + '"], "n": 1}'],
      ['{"Cookie"=>"sid=' + V + '; a=b", "n"=>1}', '{"Cookie"=>"' + R + '", "n"=>1}'],
      ['{\\"password\\"=>\\"' + V + ' x\\"}', '{\\"password\\"=' + R + '"' + R + '\\"}']
    ]);
    for (const input of ['cookies => none set', 'a := b', 'x => y', 'tokens[0] => y', 'token: ']) assert.equal(module.redactSecrets(input), input);
  });

  test(label + ' knows the same key names in text as in records', () => {
    for (const key of ['pwd', 'access_key', 'sessionKey', 'encryption-key', 'csrf_token', 'XSRF-Token']) {
      check(module, [[key + '=' + V, key + '=' + R], ['{"' + key + '": "' + V + ' x"}', '{"' + key + '": "' + R + '"}']]);
      assert.equal(module.sanitizeLogRecord({ [key]: V })[key], R);
    }
    for (const input of ['bob : TTY=x ; PWD=/home/bob ; USER=root', 'PWD="/home/a b"', 'pwd: ~/src', 'PWD=C:\\src']) assert.equal(module.redactSecrets(input), input);
    for (const input of ['12:34:56', '1234567890: a sentence', 'id 12345678:' + 'a'.repeat(29)]) assert.equal(module.redactSecrets(input), input);
  });

  test(label + ' knows a longer name that ends in a key name', () => {
    for (const key of ['DB_PASSWORD', 'AWS_SECRET_ACCESS_KEY', 'stripe-api-key', 'MY_AWS_SECRET_ACCESS_KEY', 'next_page_token', 'user__passwd', 'app_session_id']) {
      check(module, [
        [key + '=' + V + ' x', key + '=' + R + ' x'],
        [key + ': "' + V + ' x"', key + ': "' + R + '"'],
        ['{"' + key + '":"' + V + ' x","n":1}', '{"' + key + '":"' + R + '","n":1}'],
        ['{\\"' + key + '\\":\\"' + V + ' x\\"}', '{\\"' + key + '\\":\\"' + R + '\\"}'],
        ['GET /cb?a=1&' + key + '=' + V + '&b=2', 'GET /cb?a=1&' + key + '=' + R + '&b=2'],
        ['x\\n' + key + '=' + V, 'x\\n' + key + '=' + R],
        ['u=%3F' + key + '%3D' + V + '&b=2', 'u=%3F' + key + '%3D' + R + '&b=2']
      ]);
      assert.equal(module.redactSecrets('\x1b[32m' + key + '\x1b[0m=' + V), '\x1b[32m' + key + '\x1b[0m=' + R);
      assert.equal(module.sanitizeLogRecord({ [key]: V })[key], R);
      assert.equal(module.sanitizeLogRecord(new Map([[key, V]]))[0][1], R);
    }
    for (const key of ['app.password', 'x-authorization', 'my_set_cookie', 'db_\x1b[31mpassword']) {
      assert.deepEqual(Object.values(module.sanitizeLogRecord({ [key]: V })), [R], key);
    }
    for (const key of ['PASSWORD_MIN_LENGTH', 'TOKEN_COUNT', 'max_tokens', 'tokens_used', 'mytoken', 'dbPassword', 'token_type', 'SECRET_NAME', 'cookie_consent']) {
      assert.equal(module.redactSecrets(key + '=5'), key + '=5');
      assert.equal(module.sanitizeLogRecord({ [key]: 5 })[key], 5);
    }
    check(module, [
      ['DB_PASSWORD=(' + V + ') x', 'DB_PASSWORD=' + R + ' x'],
      ['postgres://${PG_USER:-bob}:${PG_PASSWORD:-bob}@db/x', 'postgres://' + R + '@db/x'],
      ['[ -z "${CI_TOKEN:-}" ]', '[ -z "${CI_TOKEN:-}" ]']
    ]);
    for (const input of ['DB_PASSWORD=<changeme>', 'MY_API_KEY={Your key here}', '"DB_PASSWORD": {"value": 1}', '"DB_TOKEN": [1, 2]', 'MY_API_KEY=<...> x']) {
      assert.equal(module.redactSecrets(input), input);
    }
    const own = module.sanitizeLogRecord({ id: 1, user_id: 2 }, { sensitiveKeys: ['id'] });
    assert.deepEqual([own.id, own.user_id], [R, 2]);
  });

  test(label + ' finds a secret in percent-encoded text', () => {
    check(module, [
      ['GET /cb?u=https%3A%2F%2Fa.test%2F%3Ftoken%3D' + V + '%26b%3D1&c=2 HTTP/1.1', 'GET /cb?u=https%3A%2F%2Fa.test%2F%3Ftoken%3D' + R + '%26b%3D1&c=2 HTTP/1.1'],
      ['u=https%3a%2f%2fbob%3a' + V + '%40a.test x', 'u=https%3a%2f%2f' + R + '%40a.test x'],
      ['q=%7B%22password%22%3A%22' + V + '%20x%22%7D&n=1', 'q=%7B%22password%22%3A%22' + R + '%22%7D&n=1'],
      ['h=Authorization%3A+Token+' + V + '&n=1', 'h=Authorization%3A+Token+' + R + '&n=1'],
      ['h=Authorization%3A%20Bearer%20' + V + '%0D%0AHost%3A%20a', 'h=Authorization%3A%20Bearer%20' + R + '%0D%0AHost%3A%20a'],
      ["h=Authorization%3A%20Token%20id%3D'" + V + "'&n=1", "h=Authorization%3A%20Token%20" + R + "&n=1"],
      ['q=Bearer%20' + V + '&n=1', 'q=Bearer%20' + R + '&n=1'],
      ['k=-----BEGIN%20PRIVATE%20KEY-----%0A' + V + '%0A-----END%20PRIVATE%20KEY-----&n=1', 'k=' + R + '&n=1'],
      ['h=Cookie%3A%20sid%3D' + V + '%3B%20a%3Db&n=1 HTTP/1.1', 'h=Cookie%3A%20' + R + '&n=1 HTTP/1.1']
    ]);
    for (const input of ['GET /a%3Fb%3D1?u=https%3A%2F%2Fa.test%2Fx&t=12%3A30 HTTP/1.1', 'u=a%3Db token refreshed', '100%3D%', 'u=%3A&password: ']) {
      assert.equal(module.redactSecrets(input), input);
    }
  });

  test(label + ' finds a value behind a line break', () => {
    for (const br of ['\n', '\r\n', '\\n', '\\r\\n', '\\t']) {
      check(module, [
        ['api_key: ' + br + '  "' + V + ' x"', 'api_key: ' + (br[0] === '\\' ? R : br) + '  "' + R + '"']
      ]);
      for (const name of ['Token', 'Bearer', 'Basic']) {
        if (br === '\\t') continue;
        check(module, [['Authorization:' + br + ' ' + name + ' ' + V, 'Authorization:' + br + ' ' + name + ' ' + R], ['Authorization: ' + name + br + ' ' + V + ' x', 'Authorization: ' + name + br + ' ' + R + ' x']]);
      }
    }
    for (const br of ['\n', '\r\n', '\\n', '\\r\\n']) {
      const params = 'username="u",' + br + '  realm="r",' + br + '  response="' + V + '"';
      check(module, [
        ['Authorization: Digest ' + params + br + 'Host: x', 'Authorization: Digest ' + R + br + 'Host: x'],
        ['Authorization: Digest' + br + ' ' + params + br + 'Host: x', 'Authorization: Digest' + br + ' ' + R + br + 'Host: x']
      ]);
    }
  });

  test(label + ' masks what 1.0.2 masked', () => {
    // Found in a review of an earlier version of these forms, where they became readable.
    check(module, [
      ...['- authorization: Token ', '> Authorization: token ', '#Authorization: Token ', '  [Authorization] => Token '].map((start) => ['Authorization:\n' + start + V, 'Authorization:\n' + start + R]),
      ['authorization==' + V, 'authorization==' + R],
      ['authorization=dGhpcyBpcyBzZWNyZXQ= ip=10.0.0.12', 'authorization=' + R + ' ip=10.0.0.12'],
      ['Authorization: SecretLettersOnlyKey== 2024-12-24', 'Authorization: ' + R + ' 2024-12-24'],
      ['Authorization: Token abcdefghij:' + V, 'Authorization: Token ' + R],
      ['Proxy-Authorization: svcuser:' + V, 'Proxy-Authorization: ' + R],
      ['Bearer ' + V + '->Bearer ' + V, 'Bearer ' + R + '>Bearer ' + R]
    ]);
    for (const input of ['Cookie:\n password=' + V, '{"msg":"password: \\"' + V + ' \\" x"}', 'msg="password=' + V + '"', "'token':'" + V + "'", 'x "api_key: ' + V + '" y', 'authorization:\n{"authorization": "Token ' + V + '"}']) {
      assert.ok(!module.redactSecrets(input).includes(V), input);
      assert.ok(!module.sanitizeLogRecord(input).includes(V), input);
    }
  });

  test(label + ' leaves comparisons, code and other ordinary text alone', () => {
    for (const input of [
      'if (next_token == ")") return', "if (next_token === '(') {", 'while db_password != x', 'id_token == other', 'type: 1234567890:' + '123e4567-e89b-12d3-a456-426614174000', '1234567890:' + 'a1b2c3d4'.repeat(4),
      'next_token = parser.expect("x")', 'f(auth_token: str, b)', '"${API_TOKEN:-}"', 'x_token: null', '"new_token": 12.5,', 'API_TOKEN=<your token>', 'API_TOKEN=$(cat x)'
    ]) assert.equal(module.redactSecrets(input), input);
  });

  test(label + ' keeps JSON valid', () => {
    for (const value of [
      { prompt: 'PWD:', ok: true }, { prompt: "DB_PWD: '", other: "it's", n: 1 }, { DB_PASSWORD: V, n: 12, db_token: 5 }, { a: { my_secret: V }, b: ['MY_API_KEY=' + V, 'x'] },
      { msg: 'DB_PASSWORD="' + V + '"', b: 1 }, { msg: 'Authorization: Token "' + V, b: 'x' }, { msg: 'MY_API_KEY:\n"' + V + '"', b: "'" }, { url: 'https://a.test/?next=%3Ftoken%3D' + V, b: '&' }
    ]) {
      for (const text of [JSON.stringify(value), JSON.stringify(value, null, 2), JSON.stringify({ inner: JSON.stringify(value) })]) {
        assert.doesNotThrow(() => JSON.parse(module.redactSecrets(text)), text);
        assert.ok(!module.redactSecrets(text).includes(V), text);
      }
    }
  });

  test(label + ' masks new token shapes', () => {
    for (const token of ['gl' + 'pat-' + 'A1'.repeat(10), 'do' + 'p_v1_' + 'a1'.repeat(32), '1234567890' + ':AA' + 'A1b'.repeat(11)]) {
      check(module, [['x ' + token + ' y', 'x ' + R + ' y']]);
    }
    const bot = '1234567890' + ':AA' + 'A1b'.repeat(11);
    check(module, [
      ['https://api.telegram.org/bot' + bot + '/getMe', 'https://api.telegram.org/bot' + R + '/getMe'],
      ['https://api.telegram.org/file/bot' + bot + '/a/b.jpg failed', 'https://api.telegram.org/file/bot' + R + '/a/b.jpg failed'],
      ['robot' + bot, 'robot' + bot], ['/bot' + bot + 'x', '/bot' + bot + 'x'], ['/botgl' + 'pat-' + 'A1'.repeat(10), '/botgl' + 'pat-' + 'A1'.repeat(10)]
    ]);
  });

  test(label + ' leaves the next line alone where it is no value', () => {
    for (const input of [
      'Authorization:\r\nHost: a.test', 'Authorization: Token\r\nX-Request-Id: ' + V, 'Authorization: Bearer\n    at handler (/srv/app/index.js:10:3)',
      'Enter password:\nWelcome bob', 'DB_PASSWORD:\nabc123def', 'API_KEY:\n' + V, 'token:\n  name: ' + V + '\n  value: x', 'secret:\n  "name": "x"', 'password:\n\n' + V, 'authorization:\nrequired', 'token\nid: 5'
    ]) assert.equal(module.redactSecrets(input), input);
  });

  test(label + ' masks a value in brackets without a doubled bracket', () => {
    check(module, [
      ['Authorization: [abc123def456]', 'Authorization: ' + R],
      ['Authorization: [abc123def456], x', 'Authorization: ' + R + ', x'],
      ['Authorization: (abc123def456)', 'Authorization: ' + R],
      ['Authorization: [Token abc123def456]', 'Authorization: [Token ' + R],
      ['authorization: ["' + V + '"]', 'authorization: ["' + R + '"]']
    ]);
    check(module, [['Authorization: [abc123def456]', 'Authorization: ***']], { replacement: '***' });
  });
}
