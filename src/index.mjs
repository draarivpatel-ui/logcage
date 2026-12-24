/*
 * logcage core.
 *
 * Zero runtime dependencies. The CommonJS build in cjs/index.cjs is generated
 * from this file by scripts/build-cjs.mjs so both module formats have identical
 * behavior.
 */

export const CODE = Object.freeze({
  INVALID_INPUT: 'ERR_LOGCAGE_INVALID_INPUT',
  INVALID_OPTIONS: 'ERR_LOGCAGE_INVALID_OPTIONS',
  LIMIT_EXCEEDED: 'ERR_LOGCAGE_LIMIT_EXCEEDED',
  OUTPUT_INVARIANT: 'ERR_LOGCAGE_OUTPUT_INVARIANT'
});

const DEFAULT_TRUNCATION_MARKER = '[truncated]';
const DEFAULT_REPLACEMENT = '[REDACTED]';
const MIN_MAX_LENGTH = 16;
const MAX_MAX_LENGTH = 1048576;
const MAX_EXTRA_SECRETS = 64;
const MAX_EXTRA_SECRET_LENGTH = 4096;
const MAX_SENSITIVE_KEYS = 128;
const MAX_REDACT_PATHS = 128;
const MAX_PATH_SEGMENTS = 64;
const MAX_KEY_LENGTH = 128;
const MAX_PATH_TEXT_LENGTH = 512;

const LINE_OPTION_KEYS = Object.freeze(['mode', 'maxLength', 'truncationMarker']);
const REDACT_OPTION_KEYS = Object.freeze(['replacement', 'extraSecrets', 'pii']);
const RECORD_ONLY_OPTION_KEYS = Object.freeze([
  'maxDepth', 'maxKeys', 'maxArrayLength', 'maxNodes', 'sensitiveKeys', 'redactPaths'
]);
const JSON_ONLY_OPTION_KEYS = Object.freeze(['timestamp', 'maxOutputBytes']);
const RECORD_OPTION_KEYS = Object.freeze([
  ...LINE_OPTION_KEYS, ...REDACT_OPTION_KEYS, ...RECORD_ONLY_OPTION_KEYS
]);
const JSON_OPTION_KEYS = Object.freeze([...RECORD_OPTION_KEYS, ...JSON_ONLY_OPTION_KEYS]);
const ALL_OPTION_KEYS = JSON_OPTION_KEYS;

const CONSOLE_METHODS = Object.freeze(['log', 'info', 'warn', 'error', 'debug', 'trace']);
const RESERVED_OBJECT_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const BUILTIN_SENSITIVE_KEYS = new Set([
  'password', 'passwd', 'pwd', 'secret', 'token', 'apikey', 'authorization',
  'cookie', 'setcookie', 'privatekey', 'accesstoken', 'refreshtoken',
  'clientsecret', 'sessionid', 'ssn', 'creditcard', 'csrftoken', 'xsrftoken',
  'secretaccesskey', 'awssecretaccesskey', 'accesskey', 'sessionkey', 'encryptionkey'
]);

const GENERIC_SECRET_KEYS = Object.freeze([
  'awssecretaccesskey', 'secretaccesskey', 'accesstoken', 'refreshtoken',
  'clientsecret', 'privatekey', 'sessionid', 'creditcard', 'password',
  'passwd', 'apikey', 'secret', 'token', 'ssn'
].sort((a, b) => b.length - a.length));

const GENERIC_SECRET_KEYS_BY_FIRST = Object.create(null);
for (const key of GENERIC_SECRET_KEYS) (GENERIC_SECRET_KEYS_BY_FIRST[key.charCodeAt(0)] ??= []).push(key);

export class LogCageError extends Error {
  constructor(code, reason, details = {}) {
    super(reason);
    this.name = 'LogCageError';
    this.code = code;
    this.reason = reason;
    if (details.field !== undefined) this.field = details.field;
    if (details.limit !== undefined) this.limit = details.limit;
    if (details.actual !== undefined) this.actual = details.actual;
  }

  toJSON() {
    const output = {
      name: this.name,
      code: this.code,
      reason: this.reason,
      message: this.message
    };
    if (this.field !== undefined) output.field = this.field;
    if (this.limit !== undefined) output.limit = this.limit;
    if (this.actual !== undefined) output.actual = this.actual;
    return output;
  }
}

function fail(code, reason, details) {
  throw new LogCageError(code, reason, details);
}

function invalidInput(reason) {
  fail(CODE.INVALID_INPUT, reason);
}

function invalidOptions(reason, field) {
  fail(CODE.INVALID_OPTIONS, reason, field === undefined ? undefined : { field });
}

function isObjectLike(value) {
  return value !== null && (typeof value === 'object' || typeof value === 'function');
}

function optionsObject(options, label) {
  if (options === undefined) return {};
  if (!isObjectLike(options) || Array.isArray(options)) invalidInput(label + ' must be an object');
  return options;
}

function assertKnownKeys(options, allowedKeys) {
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(options)) {
    if (!allowed.has(key)) invalidOptions('options contain an unknown key');
  }
}

function booleanValue(value, fallback, field) {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') invalidOptions(field + ' must be a boolean', field);
  return value;
}

function integerValue(value, fallback, min, max, field) {
  if (value === undefined) return fallback;
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min || value > max) {
    invalidOptions(field + ' must be a safe integer in range', field);
  }
  return value;
}

function stringValue(value, fallback, min, max, field) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || value.length < min || value.length > max) {
    invalidOptions(field + ' must be a string in range', field);
  }
  return value;
}

function isAsciiAlpha(code) {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isAsciiDigit(code) {
  return code >= 48 && code <= 57;
}

function isAsciiAlphaNumeric(code) {
  return isAsciiAlpha(code) || isAsciiDigit(code);
}

function asciiLower(ch) {
  const code = ch.charCodeAt(0);
  return code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : ch;
}

function startsWithAsciiAt(text, index, pattern) {
  if (index + pattern.length > text.length) return false;
  for (let i = 0; i < pattern.length; i += 1) {
    if (text.charCodeAt(index + i) !== pattern.charCodeAt(i)) return false;
  }
  return true;
}

function startsWithAsciiCaseInsensitiveAt(text, index, pattern) {
  if (index + pattern.length > text.length) return false;
  for (let i = 0; i < pattern.length; i += 1) {
    if (asciiLower(text[index + i]) !== asciiLower(pattern[i])) return false;
  }
  return true;
}

function isUnsafeControlOrFormat(cp) {
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) return true;
  if (cp === 0x2028 || cp === 0x2029) return true;
  if (cp === 0x00ad) return true;
  if (cp >= 0x0600 && cp <= 0x0605) return true;
  if (cp === 0x061c || cp === 0x06dd || cp === 0x070f) return true;
  if (cp === 0x0890 || cp === 0x0891 || cp === 0x08e2) return true;
  if (cp === 0x180e) return true;
  if (cp >= 0x200b && cp <= 0x200f) return true;
  if (cp >= 0x202a && cp <= 0x202e) return true;
  if (cp >= 0x2060 && cp <= 0x206f) return true;
  if (cp === 0xfeff) return true;
  if (cp >= 0xfe00 && cp <= 0xfe0f) return true;
  if (cp >= 0xfff9 && cp <= 0xfffb) return true;
  if (cp === 0x110bd || cp === 0x110cd) return true;
  if (cp >= 0x13430 && cp <= 0x1343f) return true;
  if (cp >= 0x1bca0 && cp <= 0x1bca3) return true;
  if (cp >= 0x1d173 && cp <= 0x1d17a) return true;
  if (cp === 0xe0001) return true;
  if (cp >= 0xe0020 && cp <= 0xe007f) return true;
  if (cp >= 0xe0100 && cp <= 0xe01ef) return true;
  if (cp >= 0xfdd0 && cp <= 0xfdef) return true;
  if ((cp & 0xfffe) === 0xfffe) return true;
  return false;
}

function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code) {
  return code >= 0xdc00 && code <= 0xdfff;
}

function hasUnsafeMarkerCharacter(text) {
  for (let i = 0; i < text.length; i += 1) {
    const first = text.charCodeAt(i);
    if (isHighSurrogate(first) || isLowSurrogate(first)) {
      if (isHighSurrogate(first) && i + 1 < text.length && isLowSurrogate(text.charCodeAt(i + 1))) {
        const cp = ((first - 0xd800) << 10) + text.charCodeAt(i + 1) - 0xdc00 + 0x10000;
        if (isUnsafeControlOrFormat(cp)) return true;
        i += 1;
        continue;
      }
      return true;
    }
    if (isUnsafeControlOrFormat(first)) return true;
  }
  return false;
}

function normalizeStringArray(value, fallback, maxCount, maxLength, field) {
  if (value === undefined) return fallback;
  if (!Array.isArray(value) || value.length > maxCount) invalidOptions(field + ' must be an array within the count limit', field);
  const output = [];
  for (const item of value) {
    if (typeof item !== 'string' || item.length === 0 || item.length > maxLength) {
      invalidOptions(field + ' entries must be non-empty strings within the length limit', field);
    }
    output.push(item);
  }
  return Object.freeze(output);
}

function normalizePii(value) {
  if (value === undefined) {
    return Object.freeze({ email: false, luhnCard: false, ssn: false, ipv4: false });
  }
  if (!isObjectLike(value) || Array.isArray(value)) invalidOptions('pii must be an object', 'pii');
  const allowed = new Set(['email', 'luhnCard', 'ssn', 'ipv4']);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) invalidOptions('pii contains an unknown key', 'pii');
  }
  return Object.freeze({
    email: booleanValue(value.email, false, 'pii.email'),
    luhnCard: booleanValue(value.luhnCard, false, 'pii.luhnCard'),
    ssn: booleanValue(value.ssn, false, 'pii.ssn'),
    ipv4: booleanValue(value.ipv4, false, 'pii.ipv4')
  });
}

function normalizeKeyName(key) {
  let output = '';
  for (let i = 0; i < key.length; i += 1) {
    let code = key.charCodeAt(i);
    let width = 1;
    if (isHighSurrogate(code) && i + 1 < key.length && isLowSurrogate(key.charCodeAt(i + 1))) {
      code = ((code - 0xd800) << 10) + key.charCodeAt(i + 1) - 0xdc00 + 0x10000;
      width = 2;
    }
    const ch = key.slice(i, i + width);
    if (ch === '_' || ch === '-' || ch === '.' || ch === ' ' || ch === '\t') {
      i += width - 1;
      continue;
    }
    if (!isUnsafeControlOrFormat(code)) {
      if (code >= 65 && code <= 90) output += String.fromCharCode(code + 32);
      else output += ch;
    }
    i += width - 1;
  }
  return output;
}

function normalizeSensitiveKeys(value) {
  const normalized = new Set(BUILTIN_SENSITIVE_KEYS);
  if (value === undefined) return normalized;
  if (!Array.isArray(value) || value.length > MAX_SENSITIVE_KEYS) {
    invalidOptions('sensitiveKeys must be an array within the count limit', 'sensitiveKeys');
  }
  for (const key of value) {
    if (typeof key !== 'string' || key.length === 0 || key.length > MAX_KEY_LENGTH) {
      invalidOptions('sensitiveKeys entries must be non-empty strings within the length limit', 'sensitiveKeys');
    }
    const canonical = normalizeKeyName(key);
    if (canonical.length === 0) invalidOptions('sensitiveKeys entries must contain a key character', 'sensitiveKeys');
    normalized.add(canonical);
  }
  return normalized;
}

function normalizePathEntry(entry) {
  let segments;
  if (typeof entry === 'string') {
    if (entry.length === 0 || entry.length > MAX_PATH_TEXT_LENGTH) {
      invalidOptions('redactPaths entries must be strings within the length limit', 'redactPaths');
    }
    segments = entry.split('.');
  } else if (Array.isArray(entry)) {
    if (entry.length === 0 || entry.length > MAX_PATH_SEGMENTS) {
      invalidOptions('redactPaths array entries must have a bounded segment count', 'redactPaths');
    }
    segments = entry;
  } else {
    invalidOptions('redactPaths entries must be strings or arrays of strings', 'redactPaths');
  }
  const normalized = [];
  for (const segment of segments) {
    if (typeof segment !== 'string' || segment.length === 0 || segment.length > MAX_KEY_LENGTH) {
      invalidOptions('redactPaths segments must be non-empty strings within the length limit', 'redactPaths');
    }
    const canonical = normalizeKeyName(segment);
    if (canonical.length === 0) invalidOptions('redactPaths segments must contain a key character', 'redactPaths');
    normalized.push(canonical);
  }
  return Object.freeze(normalized);
}

function normalizeRedactPaths(value) {
  if (value === undefined) return Object.freeze([]);
  if (!Array.isArray(value) || value.length > MAX_REDACT_PATHS) {
    invalidOptions('redactPaths must be an array within the count limit', 'redactPaths');
  }
  return Object.freeze(value.map(normalizePathEntry));
}

function normalizeTimestamp(value) {
  if (value === undefined) return undefined;
  if (typeof value === 'string') {
    if (value.length === 0 || value.length > 128) invalidOptions('timestamp must be a string within the length limit', 'timestamp');
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || Math.abs(value) > 8640000000000000) {
      invalidOptions('timestamp number must be a finite valid Date time', 'timestamp');
    }
    return value;
  }
  if (value instanceof Date) {
    if (!Number.isFinite(value.getTime())) invalidOptions('timestamp Date must be valid', 'timestamp');
    return new Date(value.getTime());
  }
  invalidOptions('timestamp must be a string, finite number or valid Date', 'timestamp');
}

function normalizeOptions(options, allowedKeys) {
  const input = optionsObject(options, 'options');
  assertKnownKeys(input, allowedKeys);

  const mode = input.mode === undefined ? 'escape' : input.mode;
  if (mode !== 'escape' && mode !== 'strip') invalidOptions('mode must be escape or strip', 'mode');

  const truncationMarker = stringValue(input.truncationMarker, DEFAULT_TRUNCATION_MARKER, 1, 64, 'truncationMarker');
  if (hasUnsafeMarkerCharacter(truncationMarker)) invalidOptions('truncationMarker contains an unsafe control or format character', 'truncationMarker');
  const maxLength = integerValue(input.maxLength, 4096, MIN_MAX_LENGTH, MAX_MAX_LENGTH, 'maxLength');
  if (maxLength <= truncationMarker.length) {
    invalidOptions('maxLength must be greater than truncationMarker length', 'maxLength');
  }

  const replacement = stringValue(input.replacement, DEFAULT_REPLACEMENT, 1, 128, 'replacement');
  if (hasUnsafeMarkerCharacter(replacement)) invalidOptions('replacement contains an unsafe control or format character', 'replacement');
  const extraSecrets = normalizeStringArray(input.extraSecrets, Object.freeze([]), MAX_EXTRA_SECRETS, MAX_EXTRA_SECRET_LENGTH, 'extraSecrets');
  const pii = normalizePii(input.pii);

  const cfg = {
    mode,
    maxLength,
    truncationMarker,
    replacement,
    extraSecrets,
    pii,
    maxDepth: integerValue(input.maxDepth, 12, 1, 64, 'maxDepth'),
    maxKeys: integerValue(input.maxKeys, 200, 1, 10000, 'maxKeys'),
    maxArrayLength: integerValue(input.maxArrayLength, 200, 1, 10000, 'maxArrayLength'),
    maxNodes: integerValue(input.maxNodes, 2000, 1, 100000, 'maxNodes'),
    sensitiveKeys: normalizeSensitiveKeys(input.sensitiveKeys),
    redactPaths: normalizeRedactPaths(input.redactPaths),
    timestamp: normalizeTimestamp(input.timestamp),
    maxOutputBytes: integerValue(input.maxOutputBytes, 262144, 1024, 4194304, 'maxOutputBytes')
  };
  return Object.freeze(cfg);
}

function assertStringInput(value, label) {
  if (typeof value !== 'string') invalidInput(label + ' must be a string');
}

function hex2(cp) {
  return cp.toString(16).padStart(2, '0');
}

function hex4(cp) {
  return cp.toString(16).padStart(4, '0');
}

function escapeForCodePoint(cp) {
  if (cp === 10) return '\\n';
  if (cp === 13) return '\\r';
  if (cp === 9) return '\\t';
  if (cp <= 0xff) return '\\x' + hex2(cp);
  if (cp <= 0xffff) return '\\u' + hex4(cp);
  return '\\u{' + cp.toString(16) + '}';
}

function scanCsiSequence(text, index) {
  let i = index;
  while (i < text.length) {
    const code = text.charCodeAt(i);
    if (code >= 0x40 && code <= 0x7e) return i + 1;
    i += 1;
  }
  return i;
}

function scanStringControlSequence(text, index, allowBel) {
  let i = index;
  while (i < text.length) {
    const code = text.charCodeAt(i);
    if (allowBel && code === 0x07) return i + 1;
    if (code === 0x9c) return i + 1;
    if (code === 0x1b) {
      if (i + 1 < text.length && text.charCodeAt(i + 1) === 0x5c) return i + 2;
    }
    i += 1;
  }
  return i;
}

function scanEscapeSequence(text, index) {
  if (index + 1 >= text.length) return index + 1;
  const next = text.charCodeAt(index + 1);
  if (next === 0x5b) return scanCsiSequence(text, index + 2);
  if (next === 0x5d) return scanStringControlSequence(text, index + 2, true);
  if (next === 0x50 || next === 0x58 || next === 0x5e || next === 0x5f) {
    return scanStringControlSequence(text, index + 2, false);
  }
  if (next === 0x1b) return index + 1;
  if ((next >= 0x28 && next <= 0x2b) || next === 0x23 || next === 0x25 || next === 0x20) {
    return Math.min(index + 3, text.length);
  }
  return Math.min(index + 2, text.length);
}

function scanC1ControlSequence(text, index, cp) {
  if (cp === 0x9b) return scanCsiSequence(text, index + 1);
  if (cp === 0x9d) return scanStringControlSequence(text, index + 1, true);
  if (cp === 0x90 || cp === 0x98 || cp === 0x9e || cp === 0x9f) {
    return scanStringControlSequence(text, index + 1, false);
  }
  return index + 1;
}

function createTruncatingAppender(maxLength, marker) {
  const chunks = [];
  let length = 0;
  let truncated = false;
  const trimForMarker = () => {
    const capacity = maxLength - marker.length;
    while (length > capacity && chunks.length > 0) {
      const removed = chunks.pop();
      length -= removed.length;
    }
  };
  return {
    append(token) {
      if (token.length === 0 || truncated) return;
      if (length + token.length <= maxLength) {
        chunks.push(token);
        length += token.length;
        return;
      }
      truncated = true;
      trimForMarker();
    },
    finish() {
      const body = chunks.join('');
      return truncated ? body + marker : body;
    },
    wasTruncated() {
      return truncated;
    }
  };
}

function isAsciiHexDigit(code) {
  return isAsciiDigit(code) || (code >= 65 && code <= 70) || (code >= 97 && code <= 102);
}

function canonicalEscapeTokenWidth(text, index) {
  if (text.charCodeAt(index) !== 92) return 0;
  const second = text.charCodeAt(index + 1);
  if (second === 110 || second === 114 || second === 116) return 2;
  if (second === 120 && isAsciiHexDigit(text.charCodeAt(index + 2)) && isAsciiHexDigit(text.charCodeAt(index + 3))) return 4;
  if (second !== 117) return 0;
  if (text.charCodeAt(index + 2) === 123) {
    let cursor = index + 3;
    let digits = 0;
    while (digits <= 6 && isAsciiHexDigit(text.charCodeAt(cursor))) {
      cursor += 1;
      digits += 1;
    }
    if (digits > 0 && digits <= 6 && text.charCodeAt(cursor) === 125) return cursor - index + 1;
    return 0;
  }
  let width = 2;
  while (width < 6 && isAsciiHexDigit(text.charCodeAt(index + width))) width += 1;
  return width === 6 ? 6 : 0;
}

function canonicalTokenWidth(text, index) {
  const escapeWidth = canonicalEscapeTokenWidth(text, index);
  if (escapeWidth !== 0) return escapeWidth;
  const first = text.charCodeAt(index);
  if (isHighSurrogate(first) && index + 1 < text.length && isLowSurrogate(text.charCodeAt(index + 1))) return 2;
  return 1;
}

function truncateCanonicalText(text, cfg) {
  const output = createTruncatingAppender(cfg.maxLength, cfg.truncationMarker);
  let index = 0;
  while (index < text.length) {
    const width = canonicalTokenWidth(text, index);
    output.append(text.slice(index, index + width));
    index += width;
  }
  return output.finish();
}

function canonicalizeLine(input, cfg) {
  const chunks = [];
  let i = 0;
  while (i < input.length) {
    const first = input.charCodeAt(i);

    if (first === 0x1b) {
      i = scanEscapeSequence(input, i);
      continue;
    }

    let cp = first;
    let width = 1;
    let loneSurrogate = false;
    if (isHighSurrogate(first)) {
      if (i + 1 < input.length && isLowSurrogate(input.charCodeAt(i + 1))) {
        cp = ((first - 0xd800) << 10) + input.charCodeAt(i + 1) - 0xdc00 + 0x10000;
        width = 2;
      } else {
        loneSurrogate = true;
      }
    } else if (isLowSurrogate(first)) {
      loneSurrogate = true;
    }

    if (!loneSurrogate && (cp === 0x90 || cp === 0x98 || cp === 0x9b || cp === 0x9d || cp === 0x9e || cp === 0x9f)) {
      i = scanC1ControlSequence(input, i, cp);
      continue;
    }

    if (loneSurrogate || isUnsafeControlOrFormat(cp)) {
      if (cfg.mode === 'escape') chunks.push(escapeForCodePoint(cp));
    } else {
      chunks.push(input.slice(i, i + width));
    }
    i += width;
  }
  return chunks.join('');
}

function sanitizeLineCore(input, cfg) {
  return truncateCanonicalText(canonicalizeLine(input, cfg), cfg);
}

export function sanitizeLogLine(input, options) {
  assertStringInput(input, 'input');
  const cfg = normalizeOptions(options, LINE_OPTION_KEYS);
  return sanitizeLineCore(input, cfg);
}

function utf8Bytes(text) {
  const bytes = [];
  for (let i = 0; i < text.length; i += 1) {
    const first = text.charCodeAt(i);
    let cp = first;
    if (isHighSurrogate(first) && i + 1 < text.length && isLowSurrogate(text.charCodeAt(i + 1))) {
      cp = ((first - 0xd800) << 10) + text.charCodeAt(i + 1) - 0xdc00 + 0x10000;
      i += 1;
    }
    if (cp < 0x80) {
      bytes.push(cp);
    } else if (cp < 0x800) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp < 0x10000) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    }
  }
  return bytes;
}

function isUriUnreservedByte(byte) {
  return isAsciiAlphaNumeric(byte) || byte === 45 || byte === 95 || byte === 46 || byte === 126;
}

function percentEncodeUtf8(text) {
  const bytes = utf8Bytes(text);
  let output = '';
  for (const byte of bytes) {
    if (isUriUnreservedByte(byte)) output += String.fromCharCode(byte);
    else output += '%' + byte.toString(16).padStart(2, '0');
  }
  return output;
}

function base64EncodeUtf8(text, urlSafe) {
  const alphabet = urlSafe
    ? 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
    : 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const bytes = utf8Bytes(text);
  let output = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const hasB = i + 1 < bytes.length;
    const hasC = i + 2 < bytes.length;
    const b = hasB ? bytes[i + 1] : 0;
    const c = hasC ? bytes[i + 2] : 0;
    output += alphabet[a >> 2];
    output += alphabet[((a & 3) << 4) | (b >> 4)];
    output += hasB ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
    output += hasC ? alphabet[c & 63] : '=';
  }
  return output;
}

function formPercentEncodeUtf8(text) {
  return percentEncodeUtf8(text).replace(/%20/g, '+');
}

function canonicalizePercentHexCase(text) {
  if (!text.includes('%')) return text;
  const chunks = [];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 37 && isAsciiHexDigit(text.charCodeAt(i + 1)) && isAsciiHexDigit(text.charCodeAt(i + 2))) {
      chunks.push('%', asciiLower(text[i + 1]), asciiLower(text[i + 2]));
      i += 2;
    } else {
      chunks.push(text[i]);
    }
  }
  return chunks.join('');
}

function isTokenCharacter(code) {
  return isAsciiAlphaNumeric(code) || code === 95 || code === 45;
}

function findExactAll(text, search, standalone) {
  const matches = [];
  let from = 0;
  while (from <= text.length) {
    const at = text.indexOf(search, from);
    if (at === -1) break;
    const end = at + search.length;
    // A standalone pass leaves a match that is part of a longer token to the detectors.
    if (standalone && (isTokenCharacter(text.charCodeAt(at - 1)) || isTokenCharacter(text.charCodeAt(end)))) {
      from = at + 1;
      continue;
    }
    matches.push([at, end]);
    from = end;
  }
  return matches;
}

function secretVariants(secret) {
  const base64 = base64EncodeUtf8(secret, false);
  const base64Url = base64EncodeUtf8(secret, true);
  const plain = new Set([secret, base64, base64.replace(/=+$/u, ''), base64Url, base64Url.replace(/=+$/u, '')]);
  const encoded = new Set([percentEncodeUtf8(secret), formPercentEncodeUtf8(secret)]);
  return [
    ...[...plain].map((value) => ({ value, percentEncoded: false })),
    ...[...encoded].filter((value) => !plain.has(value)).map((value) => ({ value, percentEncoded: true }))
  ];
}

function findExtraSecrets(text, extraSecrets, minLength) {
  const patterns = extraSecrets.filter((secret) => secret.length >= minLength).flatMap(secretVariants);
  if (patterns.length === 0) return [];
  const lowerHex = canonicalizePercentHexCase(text);
  const matches = [];
  for (const { value, percentEncoded } of patterns) {
    for (const match of findExactAll(percentEncoded ? lowerHex : text, value, minLength > 1)) matches.push(match);
  }
  // Two secrets can overlap in the text. Replacing only the longer one would leave a part of the other.
  return mergeHits(matches);
}

function isPemLabelChar(code) {
  return isAsciiAlphaNumeric(code) || code === 32;
}

function parsePemBegin(text, index) {
  const prefix = '-----BEGIN ';
  if (!startsWithAsciiAt(text, index, prefix)) return null;
  let i = index + prefix.length;
  const labelStart = i;
  while (i < text.length && text.charCodeAt(i) !== 45 && text.charCodeAt(i) !== 10 && text.charCodeAt(i) !== 13 && i - labelStart <= 64) {
    if (!isPemLabelChar(text.charCodeAt(i))) return null;
    i += 1;
  }
  if (i - labelStart > 64 || !startsWithAsciiAt(text, i, '-----')) return null;
  const label = text.slice(labelStart, i);
  if (label.length === 0 || label.length > 64 || !label.endsWith('PRIVATE KEY')) return null;
  return {
    label,
    end: i + 5,
    endMarker: '-----END ' + label + '-----'
  };
}

function findPemBlocks(text) {
  const spans = [];
  let index = text.indexOf('-----BEGIN ');
  while (index !== -1) {
    const begin = parsePemBegin(text, index);
    let next = index + 1;
    if (begin) {
      const endAt = text.indexOf(begin.endMarker, begin.end);
      next = endAt === -1 ? text.length : endAt + begin.endMarker.length;
      spans.push(index, next);
    }
    index = text.indexOf('-----BEGIN ', next);
  }
  return spans;
}

function isSchemeChar(code) {
  return isAsciiAlphaNumeric(code) || code === 43 || code === 45 || code === 46;
}

function isAuthorityTerminator(code) {
  return code <= 0x20 || code === 0x7f || code === 47 || code === 63 || code === 35 ||
    code === 34 || code === 39 || code === 60 || code === 62 || code === 92;
}

function findUrlCredentials(text) {
  const spans = [];
  let index = 0;
  while (index < text.length) {
    if (!isAsciiAlpha(text.charCodeAt(index))) {
      index += 1;
      continue;
    }

    let schemeEnd = index + 1;
    while (schemeEnd < text.length && schemeEnd - index <= 32 && isSchemeChar(text.charCodeAt(schemeEnd))) schemeEnd += 1;
    if (!startsWithAsciiAt(text, schemeEnd, '://')) {
      index += 1;
      continue;
    }

    const authorityStart = schemeEnd + 3;
    let authorityEnd = authorityStart;
    let at = -1;
    while (authorityEnd < text.length && !isAuthorityTerminator(text.charCodeAt(authorityEnd))) {
      if (text.charCodeAt(authorityEnd) === 64) at = authorityEnd;
      authorityEnd += 1;
    }
    if (at !== -1) spans.push(authorityStart, at);
    index = authorityEnd;
  }
  return spans;
}

function isAsciiWordBoundaryBefore(text, index) {
  if (index <= 0) return true;
  const code = text.charCodeAt(index - 1);
  return !isAsciiAlphaNumeric(code) && code !== 95;
}

function isBearerTokenChar(code) {
  return isAsciiAlphaNumeric(code) || code === 45 || code === 46 || code === 95 || code === 126 ||
    code === 43 || code === 47 || code === 61;
}

function looksLikeTokenShape(token) {
  if (token.length < 8) return false;
  if (token.length >= 24) return true;
  let hasDigit = false;
  let hasSymbol = false;
  for (let i = 0; i < token.length; i += 1) {
    const code = token.charCodeAt(i);
    if (isAsciiDigit(code)) hasDigit = true;
    else if (!isAsciiAlpha(code)) hasSymbol = true;
  }
  return hasDigit || hasSymbol;
}

function isQuote(code) {
  return code === 34 || code === 39;
}

function skipBlanks(text, index) {
  let cursor = index;
  while (cursor < text.length && (text.charCodeAt(cursor) === 32 || text.charCodeAt(cursor) === 9)) cursor += 1;
  return cursor;
}

function skipBackslashes(text, index) {
  let cursor = index;
  while (text.charCodeAt(cursor) === 92) cursor += 1;
  return cursor;
}

/** A quote at index. In JSON text inside a string it has backslashes in front; level counts them. */
function openingQuote(text, index) {
  const cursor = skipBackslashes(text, index);
  const quote = text.charCodeAt(cursor);
  return isQuote(quote) ? { quote, level: cursor - index, valueStart: cursor + 1 } : null;
}

function lastWordStart(text, start, end) {
  let index = end;
  while (index > start && isTokenCharacter(text.charCodeAt(index - 1))) index -= 1;
  return index;
}

/** Where to go on behind a closing quote. If a colon or equals sign follows, the last word in the quotes is a key name, so read it again. */
function resumeAfterQuote(text, start, end, quoteIndex) {
  if (!isAssignment(text.charCodeAt(skipBlanks(text, quoteIndex + 1)))) return quoteIndex + 1;
  return lastWordStart(text, start, end);
}

/** Where a quoted value ends, and where to go on. An unclosed value ends with its line, or at a quote of the text around it. */
function quotedValueEnd(text, start, { quote, level }) {
  let index = start;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 10 || code === 13) return { end: index, resume: index };
    if (code === quote) return { end: index, resume: resumeAfterQuote(text, start, index, index) };
    if (code !== 92) {
      index += 1;
      continue;
    }
    const runStart = index;
    while (text.charCodeAt(index) === 92) index += 1;
    const run = index - runStart;
    if (text.charCodeAt(index) === quote) {
      if (run < level) return { end: runStart, resume: resumeAfterQuote(text, start, runStart, index) };
      if (run % (2 * (level + 1)) === level) return { end: index - level, resume: resumeAfterQuote(text, start, index - level, index) };
      index += 1;
    } else if (run % 2 === 1) {
      index += 1;
    }
  }
  return { end: text.length, resume: text.length };
}

function hasAuthorizationHeaderContext(text, index) {
  let cursor = index - 1;
  if (isQuote(text.charCodeAt(cursor))) cursor -= 1;
  while (cursor >= 0 && (text.charCodeAt(cursor) === 32 || text.charCodeAt(cursor) === 9)) cursor -= 1;
  if (cursor < 0 || text.charCodeAt(cursor) !== 58) return false;
  cursor -= 1;
  while (cursor >= 0 && (text.charCodeAt(cursor) === 32 || text.charCodeAt(cursor) === 9)) cursor -= 1;
  if (isQuote(text.charCodeAt(cursor))) cursor -= 1;
  const word = 'authorization';
  const start = cursor - word.length + 1;
  if (start < 0 || !startsWithAsciiCaseInsensitiveAt(text, start, word)) return false;
  if (start === 0) return true;
  const before = text.charCodeAt(start - 1);
  return !isAsciiAlphaNumeric(before) && before !== 95;
}

function findAuthSchemeTokens(text) {
  const spans = [];
  let index = 0;
  while (index < text.length) {
    let schemeLength = 0;
    if ((text.charCodeAt(index) | 32) !== 98) {
      index += 1;
      continue;
    }
    if (startsWithAsciiCaseInsensitiveAt(text, index, 'bearer')) schemeLength = 6;
    else if (startsWithAsciiCaseInsensitiveAt(text, index, 'basic')) schemeLength = 5;
    if (schemeLength === 0 || !isAsciiWordBoundaryBefore(text, index)) {
      index += 1;
      continue;
    }
    const tokenStart = skipBlanks(text, index + schemeLength);
    if (tokenStart === index + schemeLength) {
      index += 1;
      continue;
    }
    let cursor = tokenStart;
    while (cursor < text.length && isBearerTokenChar(text.charCodeAt(cursor))) cursor += 1;
    const token = text.slice(tokenStart, cursor);
    if (token.length === 0 || (!hasAuthorizationHeaderContext(text, index) && !looksLikeTokenShape(token))) {
      index += 1;
      continue;
    }
    spans.push(tokenStart, cursor);
    index = cursor;
  }
  return spans;
}

const AUTH_HEADER_RE = /(?<![A-Za-z0-9])authorization(?:\\*["'])?\]?[ \t]*(?:=>|:=|[:=])[ \t]*([[(]?(?:[bu]{1,2}(?=\\*["']))?)/gi;
const AUTH_SCHEME_RE = /^([A-Za-z][A-Za-z0-9-]*)[ \t]+/;
const AUTH_CREDENTIAL_RE = /[^\s"',;\\]+/y;
const AUTH_QUOTED_PARAMETER_RE = /^[A-Za-z0-9_-]+[ \t]*=[ \t]*\\*["']/;
const AUTH_TOKEN_SCHEMES = new Set([
  'token', 'apikey', 'api-key', 'key', 'jwt', 'dpop', 'negotiate', 'ntlm', 'hmac', 'bot',
  'sso-key', 'splunk', 'sharedkey', 'sharedkeylite', 'sharedaccesssignature', 'privatetoken'
]);
const AUTH_PARAMETER_SCHEMES = new Set([
  'digest', 'oauth', 'hawk', 'signature', 'mac', 'vapid', 'mutual', 'scram-sha-1', 'scram-sha-256', 'aws4-hmac-sha256'
]);

/** End of an unquoted header value: a line break, or a written one (backslash n) outside quotes. */
function headerValueEnd(text, start) {
  let quoted = false;
  let index = start;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    if (code === 10 || code === 13) return index;
    if (code === 34) quoted = !quoted;
    if (code === 92 && !quoted) {
      let end = index + 1;
      while (text.charCodeAt(end) === 92) end += 1;
      const next = text.charCodeAt(end);
      if (next === 110 || next === 114) return index;
      index = end;
      continue;
    }
    index += 1;
  }
  return index;
}

// Words that are no credential although they hold a symbol: role-based, or a name in program code.
const TWO_WORDS_RE = /^[A-Z]?[a-z]+-[A-Z]?[a-z]+$/;
const LABEL_RE = /^[A-Za-z]+(?:[_-][A-Za-z]+)*:$/;
const CODE_NAME_RE = /^[A-Za-z_]+(?:\??\.[A-Za-z_]+)+$/;
const CODE_WORD_RE = /(?:^|\.)(?:req|request|res|response|headers?|config|options|env|ctx|context|event|process|this|self)(?:\??\.|$)/;

function isClosingPunctuation(code) {
  return code === 33 || code === 40 || code === 41 || code === 44 || code === 46 || code === 58 || code === 59 || code === 63 ||
    code === 91 || code === 93 || code === 123 || code === 125;
}

/** Stricter than looksLikeTokenShape, for a value that follows the header name. Everything unclear counts as a credential. */
function looksLikeCredential(text, start, stop) {
  const token = text.slice(start, stop);
  if (!looksLikeTokenShape(token)) return false;
  let end = token.length;
  while (end > 0 && isClosingPunctuation(token.charCodeAt(end - 1))) end -= 1;
  if (end > 64) return true;
  const word = token.slice(0, end);
  if (isSecretName(word) && isAssignment(text.charCodeAt(skipBlanks(text, stop)))) return false;
  if (CODE_NAME_RE.test(word) && CODE_WORD_RE.test(word)) return false;
  return word.length >= 24 || !(/^[A-Za-z]*$/.test(word) || TWO_WORDS_RE.test(word));
}

/** A name that findGenericKeyValues knows, also behind a prefix such as x-. Anything but letters makes it unclear. */
function isSecretName(word) {
  if (word.length > 24 || !/^[A-Za-z_-]+$/.test(word)) return false;
  for (let index = 0; index !== -1 && index < word.length; index = word.indexOf('-', index) + 1 || -1) {
    const match = matchGenericSecretKey(word, index);
    if (match !== null && match.end === word.length) return true;
  }
  return false;
}

/** The end of the credential at index, or -1. */
function credentialEnd(text, index, end) {
  AUTH_CREDENTIAL_RE.lastIndex = index;
  return index < end && AUTH_CREDENTIAL_RE.test(text) ? Math.min(AUTH_CREDENTIAL_RE.lastIndex, end) : -1;
}

/** Says if a word between start and end looks like a credential. */
function hasCredential(text, start, end) {
  for (let index = start; index < end; index += 1) {
    const stop = credentialEnd(text, index, end);
    if (stop === -1) continue;
    if (looksLikeCredential(text, index, stop)) return true;
    index = stop;
  }
  return false;
}

/** One or more earlier masks with nothing but punctuation behind them. */
function isMasked(text, index, end, replacement) {
  if (!text.startsWith(replacement, index)) return false;
  let cursor = index;
  while (cursor < end) {
    if (text.startsWith(replacement, cursor)) cursor += replacement.length;
    else if (isClosingPunctuation(text.charCodeAt(cursor))) cursor += 1;
    else break;
  }
  return credentialEnd(text, cursor, end) === -1;
}

/**
 * Credentials in an Authorization or Proxy-Authorization header, for schemes other than Bearer and Basic.
 * The spans can overlap with those of other detectors, for example when a key name follows the header name.
 */
function findAuthorizationHeaders(text, replacement) {
  const spans = [];
  let covered = 0;
  // More than one header can stand in a line, so these are looked up once and kept until they are passed.
  let lineEnd = -1;
  let nextEquals = -1;
  // Note the credential at index, if there is one. Signs and names in front of it are passed over.
  // In a row of names, a later header leads to the same place as the first one, so the row is walked once.
  let walkedFrom = 0;
  let walkedTo = -1;
  let walkedResult = false;
  // The last masked word. It can hold more header names.
  let maskedFrom = 0;
  let maskedTo = -1;
  const take = (index, end, isKnownScheme) => {
    if (!isKnownScheme && index >= walkedFrom && index <= walkedTo) return walkedResult;
    let start = index;
    const finish = (result) => {
      if (!isKnownScheme) {
        walkedFrom = index;
        walkedTo = start;
        walkedResult = result;
      }
      return result;
    };
    let stop = -1;
    while (!isMasked(text, start, end, replacement)) {
      if (start >= maskedFrom && start < maskedTo) return finish(true);
      // The end of a word is looked up once, however many signs and names it holds.
      if (start >= stop) stop = credentialEnd(text, start, end);
      if (stop === -1) return finish(false);
      const key = matchGenericSecretKey(text, start);
      if (isAssignment(text.charCodeAt(start))) {
        start += text.charCodeAt(start + 1) === 62 ? 2 : 1;
      } else if (key !== null && key.end < stop && isAssignment(text.charCodeAt(key.end))) {
        start = key.end;
      } else if (!isKnownScheme && stop - start <= 24 && LABEL_RE.test(text.slice(start, stop))) {
        start = stop;
      } else {
        if (!isKnownScheme && !looksLikeCredential(text, start, stop)) return finish(false);
        spans.push([start, stop]);
        maskedFrom = start;
        maskedTo = stop;
        return finish(true);
      }
      if (start >= stop) start = skipBlanks(text, start);
    }
    return finish(true);
  };
  for (const match of text.matchAll(AUTH_HEADER_RE)) {
    if (match.index < covered) continue;
    let start = match.index + match[0].length;
    if (text.startsWith(replacement, start - match[1].length)) start -= match[1].length;
    const opening = openingQuote(text, start);
    if (opening) start = opening.valueStart;
    if (!opening && start >= lineEnd) lineEnd = headerValueEnd(text, start);
    const { end, resume } = opening ? quotedValueEnd(text, start, opening) : { end: lineEnd, resume: 0 };
    if (opening) covered = resume;
    const value = text.slice(start, end);
    const scheme = AUTH_SCHEME_RE.exec(value);
    const name = scheme ? scheme[1].toLowerCase() : '';
    const rest = scheme ? value.slice(scheme[0].length) : '';
    const restStart = end - rest.length;
    const isKnownScheme = AUTH_TOKEN_SCHEMES.has(name) || AUTH_PARAMETER_SCHEMES.has(name);
    if (opening && rest.length > 0 && (isKnownScheme || name === 'bearer' || name === 'basic')) {
      spans.push([restStart, end]);
      continue;
    }
    if (name === 'bearer' || name === 'basic') continue;
    // Digest and similar schemes carry a list of parameters up to the end of the value.
    if (AUTH_PARAMETER_SCHEMES.has(name) && nextEquals < restStart) {
      nextEquals = text.indexOf('=', restStart);
      if (nextEquals === -1) nextEquals = text.length;
    }
    if ((AUTH_PARAMETER_SCHEMES.has(name) && nextEquals < end) || AUTH_QUOTED_PARAMETER_RE.test(rest)) {
      spans.push([restStart, end]);
      covered = end;
      continue;
    }
    // A quoted value of more than one word that holds a credential goes as a whole.
    const isUnclearScheme = scheme && !isKnownScheme && looksLikeCredential(text, start, start + scheme[1].length);
    if (opening && isUnclearScheme) {
      spans.push([start, end]);
      continue;
    }
    if (opening && scheme && hasCredential(text, restStart, end)) {
      spans.push([restStart, end]);
      continue;
    }
    if (scheme && take(restStart, end, AUTH_TOKEN_SCHEMES.has(name))) {
      // What stands in the place of the scheme can be a credential too.
      if (isUnclearScheme) spans.push([start, start + scheme[1].length]);
      continue;
    }
    if (!scheme && opening) {
      const isKey = resume < end && isSecretName(value);
      if (end > start && !isKey) spans.push([start, end]);
      continue;
    }
    if (!AUTH_PARAMETER_SCHEMES.has(name)) take(start, end, false);
  }
  return spans;
}

function matchCookieHeaderName(text, index) {
  const first = text.charCodeAt(index) | 32;
  if (first !== 99 && first !== 115) return 0;
  if (startsWithAsciiCaseInsensitiveAt(text, index, 'set-cookie')) return 'set-cookie'.length;
  if (startsWithAsciiCaseInsensitiveAt(text, index, 'cookie')) return 'cookie'.length;
  return 0;
}

/** Already masked, and a written line break follows: the next lines are not part of the header. */
function isMaskedLine(text, index, replacement) {
  const end = index + replacement.length;
  return text.startsWith(replacement, index) && text.charCodeAt(end) === 92 &&
    (text.charCodeAt(end + 1) === 110 || text.charCodeAt(end + 1) === 114);
}

function findCookieHeaders(text, replacement) {
  const spans = [];
  let index = 0;
  while (index < text.length) {
    const nameLength = matchCookieHeaderName(text, index);
    if (nameLength === 0 || !isAsciiWordBoundaryBefore(text, index)) {
      index += 1;
      continue;
    }
    let cursor = index + nameLength;
    if (isAsciiAlphaNumeric(text.charCodeAt(cursor)) || text.charCodeAt(cursor) === 95) {
      index += 1;
      continue;
    }
    const nameQuote = openingQuote(text, cursor);
    if (nameQuote) cursor = nameQuote.valueStart;
    cursor = skipBlanks(text, cursor);
    if (text.charCodeAt(cursor) !== 58) {
      index += 1;
      continue;
    }
    cursor = skipBlanks(text, cursor + 1);
    const opening = nameQuote ? openingQuote(text, cursor) : null;
    let valueEnd = cursor;
    let resume = 0;
    if (opening) {
      cursor = opening.valueStart;
      ({ end: valueEnd, resume } = quotedValueEnd(text, cursor, opening));
    } else if (isMaskedLine(text, cursor, replacement)) {
      valueEnd = cursor + replacement.length;
    } else {
      while (valueEnd < text.length && text.charCodeAt(valueEnd) !== 10 && text.charCodeAt(valueEnd) !== 13) valueEnd += 1;
    }
    spans.push(cursor, valueEnd);
    index = resume || valueEnd;
  }
  return spans;
}

function isAssignment(code) {
  return code === 58 || code === 61;
}

function isKeySeparator(code) {
  return code === 95 || code === 45;
}

function matchGenericSecretKey(text, index) {
  let first = index;
  while (isKeySeparator(text.charCodeAt(first))) first += 1;
  const candidates = GENERIC_SECRET_KEYS_BY_FIRST[text.charCodeAt(first) | 32];
  if (candidates === undefined) return null;
  for (const canonical of candidates) {
    let ti = first + 1;
    let ki = 1;
    while (ki < canonical.length) {
      while (isKeySeparator(text.charCodeAt(ti))) ti += 1;
      // The names are lower case letters, and only a letter becomes one with this bit set.
      if ((text.charCodeAt(ti) | 32) !== canonical.charCodeAt(ki)) break;
      ti += 1;
      ki += 1;
    }
    if (ki === canonical.length && !isAsciiAlphaNumeric(text.charCodeAt(ti))) return { end: ti, canonical };
  }
  return null;
}

function findGenericKeyValues(text, replacement) {
  const spans = [];
  let index = 0;
  let separatorEnd = 0;
  let separatorMatch = null;
  while (index < text.length) {
    let keyMatch;
    if (isKeySeparator(text.charCodeAt(index))) {
      // Every start inside one run of separators finds the same key, so look once per run.
      if (index >= separatorEnd) {
        separatorEnd = index + 1;
        while (separatorEnd < text.length && isKeySeparator(text.charCodeAt(separatorEnd))) separatorEnd += 1;
        separatorMatch = matchGenericSecretKey(text, separatorEnd);
      }
      keyMatch = separatorMatch;
    } else {
      keyMatch = matchGenericSecretKey(text, index);
    }
    if (!keyMatch || !isAsciiWordBoundaryBefore(text, index)) {
      index += 1;
      continue;
    }
    const keyQuote = openingQuote(text, keyMatch.end);
    let cursor = skipBlanks(text, keyQuote ? keyQuote.valueStart : keyMatch.end);
    if (!isAssignment(text.charCodeAt(cursor))) {
      index += 1;
      continue;
    }
    cursor = skipBlanks(text, cursor + 1);

    const opening = openingQuote(text, cursor);
    if (opening) {
      const { end, resume } = quotedValueEnd(text, opening.valueStart, opening);
      if (end > opening.valueStart) {
        spans.push(opening.valueStart, end);
        index = resume;
      } else {
        index = opening.valueStart;
      }
      continue;
    }

    let valueEnd = cursor;
    while (valueEnd < text.length && !isValueDelimiter(text.charCodeAt(valueEnd))) valueEnd += 1;
    // The backslashes behind an earlier mask belong to the quote that follows.
    if (isQuote(text.charCodeAt(valueEnd)) && text.startsWith(replacement, cursor) && skipBackslashes(text, cursor + replacement.length) === valueEnd) valueEnd = cursor + replacement.length;
    if (valueEnd > cursor) {
      spans.push(cursor, valueEnd);
      // The value can be a key name with a value of its own: token: password: x
      index = isAssignment(text.charCodeAt(valueEnd - 1)) ? lastWordStart(text, cursor, valueEnd - 1) : valueEnd;
    } else {
      index += 1;
    }
  }
  return spans;
}

/** Where an unquoted value ends: white space or a control, comma, semicolon, ampersand or quote. */
function isValueDelimiter(code) {
  return code <= 32 || code === 44 || code === 59 || code === 38 || isQuote(code);
}

const JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.(?:[A-Za-z0-9_-]{8,})?(?![A-Za-z0-9_-])/g;

const VENDOR_TOKEN_PATTERNS = Object.freeze([
  /(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}(?![A-Z0-9])/g,
  /(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])/g,
  /(?<![A-Za-z0-9_])(?:[sr]k_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{12,})(?![A-Za-z0-9_])/g,
  /(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9])xapp-[A-Za-z0-9-]{10,}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9])sk-(?:proj-)?[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{30,}(?![A-Za-z0-9_])/g,
  /(?<![A-Za-z0-9_-])pypi-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  /(?<![A-Za-z0-9_-])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g
]);

function findPattern(text, pattern, accept) {
  const spans = [];
  for (const match of text.matchAll(pattern)) {
    if (accept === undefined || accept(match[0])) spans.push(match.index, match.index + match[0].length);
  }
  return spans;
}

const EMAIL_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])/g;
const SSN_RE = /(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/g;
const IPV4_RE = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)/g;

function validSsn(value) {
  const area = Number(value.slice(0, 3));
  const group = Number(value.slice(4, 6));
  const serial = Number(value.slice(7, 11));
  return area !== 0 && area !== 666 && area < 900 && group !== 0 && serial !== 0;
}

function validIpv4(value) {
  const parts = value.split('.');
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (part.length === 0 || part.length > 3 || !/^\d+$/u.test(part)) return false;
    if (Number(part) > 255) return false;
  }
  return true;
}

function luhnValid(digits) {
  let sum = 0;
  let doubleDigit = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let value = digits.charCodeAt(i) - 48;
    if (doubleDigit) {
      value *= 2;
      if (value > 9) value -= 9;
    }
    sum += value;
    doubleDigit = !doubleDigit;
  }
  return sum % 10 === 0;
}

function findLuhnCards(text) {
  const spans = [];
  let index = 0;
  while (index < text.length) {
    if (!isAsciiDigit(text.charCodeAt(index)) || (index > 0 && isAsciiAlphaNumeric(text.charCodeAt(index - 1)))) {
      index += 1;
      continue;
    }
    let cursor = index;
    let digits = '';
    let end = index;
    while (cursor < text.length) {
      const code = text.charCodeAt(cursor);
      if (isAsciiDigit(code)) {
        digits += text[cursor];
        cursor += 1;
        end = cursor;
        continue;
      }
      if ((code === 32 || code === 45) && cursor + 1 < text.length && isAsciiDigit(text.charCodeAt(cursor + 1)) && digits.length > 0) {
        cursor += 1;
        continue;
      }
      break;
    }
    const after = text.charCodeAt(end);
    if (digits.length >= 13 && digits.length <= 19 && luhnValid(digits) && (end >= text.length || !isAsciiAlphaNumeric(after))) {
      spans.push(index, end);
    }
    index = end;
  }
  return spans;
}

/*
 * Detection views.
 *
 * Terminal codes and invisible characters can stand in front of a secret or
 * inside it. The detectors therefore also read the text as a person would see
 * it: without them. Each character of such a view knows its place in the
 * original text, so a match is replaced there, with the codes inside it, and
 * codes around it stay.
 */

// Codes that programs write to colour text, clear a line or move the cursor.
const STYLE_CODE_RE = /[?<=>]?\d{0,4}(?:[;:]\d{0,4}){0,31}[mKJHGhl]/y;
// The number in front of the content of a title (0;) or a link (8;;).
const STRING_PARAMETER_RE = /\d{1,4};{1,2}/y;
// Colour codes after a log system has dropped the escape character.
const BARE_STYLE_CODE_RE = /\[\d{1,3}(?:;\d{1,3}){0,15}[mK]/y;
// Characters written as text, for example \n or \u001b in a JSON string.
const ESCAPE_TEXT_RE = /\\+(?:U([0-9A-Fa-f]{8})|u\{0{0,8}([0-9A-Fa-f]{1,6})\}|u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2})|(033|[eE](?=\[))|[abfnrtv0])/y;
const VIEW_NEEDED_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\uffff\\%]|\[\d{1,3}[;mK]/;

// What a detector needs a word boundary in front of.
const SECRET_START_RE = new RegExp(
  '[_-]{0,8}(?:' + GENERIC_SECRET_KEYS.map((key) => key.split('').join('[_-]{0,8}')).join('|') + ')' +
  '[\\\\"\']{0,8}[ \\t]{0,64}[:=]|(?:proxy-)?authorization|(?:set-)?cookie|(?:bearer|basic)[ \\t]|' +
  'A[A-Z]{3}[A-Z0-9]{16}|gh[pousr]_|github_pat_|[sr]k_(?:live|test)_|whsec_|xox[baprs]-|xapp-|sk-|npm_|pypi-|AIza|eyJ', 'iy'
);
const FIXED_LENGTH_TOKENS = Object.freeze([
  [20, /^(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}$/],
  [39, /^AIza[A-Za-z0-9_-]{35}$/]
]);
const READING = Object.freeze({ WHOLE: 0, PARAMETERS: 1, START: 2 });
const START_HINT = -1;
const END_HINT = -2;

/** Characters a reader does not see. A few of them are not unsafe, so the sanitizer leaves them. */
function isInvisible(cp) {
  return (isUnsafeControlOrFormat(cp) && !isLineBreakOrTab(cp)) || cp === 0x034f || cp === 0x115f || cp === 0x1160 ||
    cp === 0x17b4 || cp === 0x17b5 || cp === 0x3164 || cp === 0xffa0 || (cp >= 0x180b && cp <= 0x180f);
}

function isLineBreakOrTab(cp) {
  return cp === 9 || cp === 10 || cp === 13 || cp === 0x85 || cp === 0x2028 || cp === 0x2029;
}

function isStringTerminator(text, index, allowBel) {
  const code = text.charCodeAt(index);
  return code === 0x9c || (allowBel && code === 0x07) || (code === 0x5c && text.charCodeAt(index - 1) === 0x1b);
}

function matchEnd(pattern, text, index) {
  pattern.lastIndex = index;
  return pattern.test(text) ? pattern.lastIndex : -1;
}

function fromCodeUnits(units) {
  let text = '';
  for (let i = 0; i < units.length; i += 8192) text += String.fromCharCode.apply(null, units.subarray(i, i + 8192));
  return text;
}

/**
 * Build a view of text without codes and invisible characters. Line breaks and tabs stay.
 *
 * A damaged code can be read in more than one way, so reading says how much of it goes:
 * WHOLE: up to where a terminal and sanitizeLogLine end it, even if that is far into the text.
 * PARAMETERS: its start and its numbers. START: its start only.
 * Ordinary colour, clear and cursor codes always go whole.
 */
function buildView(text, reading) {
  const whole = reading === READING.WHOLE;
  const length = text.length;
  const units = new Uint16Array(length);
  const starts = new Int32Array(length);
  const ends = new Int32Array(length);
  const marks = [];
  let size = 0;
  let index = 0;
  let removed = false;
  let codeStart = -1;
  let payloadEnd = -1;
  const nextTerminator = new Map();

  const keep = (end) => {
    while (index < end) {
      units[size] = text.charCodeAt(index);
      starts[size] = codeStart === -1 ? index : codeStart;
      ends[size] = index + 1;
      codeStart = -1;
      size += 1;
      index += 1;
    }
  };
  const mark = (isCut) => {
    if (marks.length > 0 && marks[marks.length - 2] === size) marks[marks.length - 1] = marks[marks.length - 1] || isCut;
    else marks.push(size, isCut);
  };
  const drop = (end) => {
    removed = true;
    index = end;
    mark(true);
  };
  // Drop only the start of a code, and its parameters if this reading says so.
  // A match right behind it also replaces the start, so no half code is left over.
  const dropStart = (bodyStart, parameterEnd) => {
    const start = index;
    drop(reading === READING.PARAMETERS ? parameterEnd : bodyStart);
    codeStart = start;
    if (index < parameterEnd) {
      keep(parameterEnd);
      mark(true);
      codeStart = start;
    }
    if (isAsciiAlphaNumeric(text.charCodeAt(index))) {
      keep(index + 1);
      mark(true);
    }
  };
  const separate = () => {
    units[size] = 32;
    starts[size] = index;
    ends[size] = END_HINT;
    size += 1;
  };
  // A link or title. Its content is read apart from the text around it, or as part of the text if it never ends.
  const dropStringStart = (bodyStart, allowBel) => {
    let end = nextTerminator.get(allowBel);
    if (end === undefined || end <= bodyStart) {
      end = scanStringControlSequence(text, bodyStart, allowBel);
      if (end === length && !isStringTerminator(text, end - 1, allowBel)) end = Infinity;
      nextTerminator.set(allowBel, end);
    }
    if (end === Infinity) {
      dropStart(bodyStart, Math.max(bodyStart, matchEnd(STRING_PARAMETER_RE, text, bodyStart)));
      return;
    }
    separate();
    drop(Math.min(end, Math.max(bodyStart, matchEnd(STRING_PARAMETER_RE, text, bodyStart))));
    payloadEnd = Math.max(payloadEnd, end);
  };
  const dropCode = (bodyStart) => {
    const styleEnd = matchEnd(STYLE_CODE_RE, text, bodyStart);
    if (styleEnd !== -1) {
      drop(styleEnd);
      return;
    }
    let parameterEnd = bodyStart;
    while (parameterEnd < length && text.charCodeAt(parameterEnd) >= 0x30 && text.charCodeAt(parameterEnd) <= 0x3f) parameterEnd += 1;
    dropStart(bodyStart, parameterEnd);
  };

  while (index < length) {
    if (payloadEnd !== -1 && index >= payloadEnd) {
      separate();
      payloadEnd = -1;
    }
    const code = text.charCodeAt(index);
    if (code === 0x1b) {
      const next = text.charCodeAt(index + 1);
      if (whole) drop(scanEscapeSequence(text, index));
      else if (next === 0x5b) dropCode(index + 2);
      else if (next === 0x5c) drop(index + 2);
      else if (next === 0x28 && (text[index + 2] === 'B' || text[index + 2] === '0')) drop(index + 3);
      else if (next === 0x5d || next === 0x50 || next === 0x58 || next === 0x5e || next === 0x5f) dropStringStart(index + 2, next === 0x5d);
      else if (next === 0x28) dropStart(index + 2, index + 2);
      else dropStart(index + 1, index + 1);
    } else if (code === 0x9b) {
      if (whole) drop(scanC1ControlSequence(text, index, code));
      else dropCode(index + 1);
    } else if (code === 0x90 || code === 0x98 || (code >= 0x9d && code <= 0x9f)) {
      if (whole) drop(scanC1ControlSequence(text, index, code));
      else dropStringStart(index + 1, code === 0x9d);
    } else if (code === 92) {
      ESCAPE_TEXT_RE.lastIndex = index;
      const match = ESCAPE_TEXT_RE.exec(text);
      if (match === null) {
        let runEnd = index + 1;
        while (text.charCodeAt(runEnd) === 92) runEnd += 1;
        keep(runEnd);
        continue;
      }
      const end = index + match[0].length;
      const hex = match[1] || match[2] || match[3] || match[4];
      const cp = match[5] ? 0x1b : hex ? parseInt(hex, 16) : 10;
      if (cp === 0x9b) dropCode(end);
      else if (cp === 0x1b && text.charCodeAt(end) === 0x5b) dropCode(end + 1);
      else if (cp === 0x1b && text.startsWith('(B', end)) drop(end + 2);
      else if (isInvisible(cp)) drop(end);
      else {
        keep(end);
        mark(false);
      }
    } else if (code === 37 && isAsciiHexDigit(text.charCodeAt(index + 1)) && isAsciiHexDigit(text.charCodeAt(index + 2))) {
      keep(index + 3);
      mark(false);
    } else if (code === 91 || code === 94 || code === 0x241b) {
      // [32m, ^[[32m and the visible escape symbol followed by [32m.
      const bodyStart = code === 91 ? index : code === 94 && text.charCodeAt(index + 1) === 91 ? index + 2 : index + 1;
      const end = code === 94 && bodyStart === index + 1 ? -1 : matchEnd(BARE_STYLE_CODE_RE, text, bodyStart);
      if (end === -1) keep(index + 1);
      else drop(end);
    } else if (code >= 0x20 && code < 0x7f) {
      keep(index + 1);
    } else {
      const paired = isHighSurrogate(code) && isLowSurrogate(text.charCodeAt(index + 1));
      const cp = paired ? text.codePointAt(index) : code;
      const lone = !paired && (isHighSurrogate(code) || isLowSurrogate(code));
      const end = index + (paired ? 2 : 1);
      if (lone || isInvisible(cp)) drop(end);
      else keep(end);
    }
  }
  return {
    text: fromCodeUnits(units.subarray(0, size)),
    starts: starts.subarray(0, size),
    ends: ends.subarray(0, size),
    marks,
    removed
  };
}

const ENCODED_TEXT_RE = /%3[ad]|%20/i;
// Without one of these there is no secret that only the decoded text shows.
const NAMED_TEXT_RE = /%40|token|secret|passw|pwd|key|session|ssn|card|cookie|authorization|bearer|basic/i;

/**
 * A view of percent-encoded text, for example an address inside another one. A character that ends an
 * encoded value is shown as a line break, so a match cannot go on into the text around it.
 */
function buildDecodedView(text) {
  const units = new Uint16Array(text.length);
  const starts = new Int32Array(text.length);
  const ends = new Int32Array(text.length);
  let size = 0;
  let index = 0;
  while (index < text.length) {
    let code = text.charCodeAt(index);
    let end = index + 1;
    if (code === 37 && isAsciiHexDigit(text.charCodeAt(index + 1)) && isAsciiHexDigit(text.charCodeAt(index + 2))) {
      const byte = parseInt(text.slice(index + 1, index + 3), 16);
      if (byte < 0x7f && (byte >= 0x20 || isLineBreakOrTab(byte))) {
        code = byte;
        end = index + 3;
      }
    } else if (code === 43) code = 32;
    else if (code <= 32 || code === 38 || code === 60 || code === 62 || code === 34 || code === 92) code = 10;
    units[size] = code;
    starts[size] = index;
    ends[size] = end;
    size += 1;
    index = end;
  }
  return { text: fromCodeUnits(units.subarray(0, size)), starts: starts.subarray(0, size), ends: ends.subarray(0, size) };
}

/**
 * A removed code, or a written line break, can also end a word: \npassword=...
 * There the view gets a space, where a secret starts right after it. A match
 * that ends at such a space goes on to the end of the word, because the code
 * could also have been inside one longer secret.
 */
function addBoundaryHints(view, cfg) {
  const { text, marks } = view;
  const anyPii = cfg.pii.email || cfg.pii.luhnCard || cfg.pii.ssn || cfg.pii.ipv4;
  const hints = [];
  for (let i = 0; i < marks.length; i += 2) {
    const at = marks[i];
    if (at === 0 || at >= text.length) continue;
    const before = text.charCodeAt(at - 1);
    const after = text.charCodeAt(at);
    if (!isTokenCharacter(before) || !isTokenCharacter(after)) continue;
    if (matchEnd(SECRET_START_RE, text, at) !== -1 || (anyPii && !isAsciiDigit(before) && isAsciiDigit(after))) hints.push(at, START_HINT);
    else if (marks[i + 1] && FIXED_LENGTH_TOKENS.some(([size, shape]) => at >= size && shape.test(text.slice(at - size, at)))) hints.push(at, END_HINT);
  }
  if (hints.length === 0) return view;

  const size = text.length + hints.length / 2;
  const starts = new Int32Array(size);
  const ends = new Int32Array(size);
  const chunks = [];
  let wordEnd = text.length;
  let sourceEnd = text.length;
  let target = size;
  for (let i = hints.length - 2; i >= 0; i -= 2) {
    const at = hints[i];
    let cursor = at;
    while (cursor < sourceEnd && !isValueDelimiter(text.charCodeAt(cursor))) cursor += 1;
    if (cursor < sourceEnd) wordEnd = cursor;
    target -= sourceEnd - at;
    starts.set(view.starts.subarray(at, sourceEnd), target);
    ends.set(view.ends.subarray(at, sourceEnd), target);
    chunks.push(text.slice(at, sourceEnd), ' ');
    target -= 1;
    starts[target] = view.ends[wordEnd - 1];
    ends[target] = hints[i + 1];
    sourceEnd = at;
  }
  starts.set(view.starts.subarray(0, sourceEnd));
  ends.set(view.ends.subarray(0, sourceEnd));
  chunks.push(text.slice(0, sourceEnd));
  return { text: chunks.reverse().join(''), starts, ends };
}

function detectionViews(text, cfg) {
  const views = [];
  if (!VIEW_NEEDED_RE.test(text)) return { views, hasCodes: false };
  let hasCodes = false;
  const add = (view) => {
    if (view.text !== text && !views.some((other) => other.text === view.text)) views.push(view);
  };
  for (const reading of [READING.WHOLE, READING.PARAMETERS, READING.START]) {
    const view = buildView(text, reading);
    add(view);
    add(addBoundaryHints(view, cfg));
    if (!view.removed) break;
    hasCodes = true;
  }
  return { views, hasCodes };
}

/** Where a match in a view is in the original text. */
function originalSpan({ starts, ends, length }, from, to) {
  let first = from;
  let last = to - 1;
  while (first < last && ends[first] < 0) first += 1;
  while (last > first && ends[last] < 0) last -= 1;
  const start = first < starts.length ? starts[first] : length;
  if (to <= from) return [start, start];
  const end = last + 1 < ends.length && ends[last + 1] === START_HINT ? Math.max(ends[last], starts[last + 1]) : ends[last];
  return [start, end];
}

/** Replace spans, a flat ordered list of start and end, in doc.text. A mapped doc also notes them as places in the original. */
function replaceSpans(doc, spans, replacement) {
  if (spans.length === 0) return;
  const { text, starts, ends } = doc;
  const chunks = [];
  let index = 0;
  for (let i = 0; i < spans.length; i += 2) {
    chunks.push(text.slice(index, spans[i]), replacement);
    index = spans[i + 1];
  }
  chunks.push(text.slice(index));
  const output = chunks.join('');
  if (starts) {
    const newStarts = new Int32Array(output.length);
    const newEnds = new Int32Array(output.length);
    let source = 0;
    let target = 0;
    for (let i = 0; i < spans.length; i += 2) {
      newStarts.set(starts.subarray(source, spans[i]), target);
      newEnds.set(ends.subarray(source, spans[i]), target);
      target += spans[i] - source;
      const hit = originalSpan(doc, spans[i], spans[i + 1]);
      doc.hits.push(hit);
      newStarts.fill(hit[0], target, target + replacement.length);
      newEnds.fill(hit[1], target, target + replacement.length);
      target += replacement.length;
      source = spans[i + 1];
    }
    newStarts.set(starts.subarray(source), target);
    newEnds.set(ends.subarray(source), target);
    doc.starts = newStarts;
    doc.ends = newEnds;
  }
  doc.text = output;
}

/*
 * Added detectors.
 *
 * They read the same text as the detectors above and only add places to them. No detector above
 * depends on them, so they cannot make a value readable that was masked without them.
 */

const ADDED_HINT_RE = /authorization|bearer|basic|passw|pwd|secret|token|key|ssn|session|card|cookie|glpat-|dop_v1_|:AA/i;
const NAME_START = '(?:(?<![A-Za-z0-9])|(?<=\\\\[nrt]))';
const STRING_PREFIX = '(?:[bBuUrRfF]{1,2}(?=\\\\*["\']))?';
const SECRET_NAME = '(?:(?:aws[_-]?)?secret[_-]?access[_-]?key|(?:access|refresh|csrf|xsrf)[_-]?token|client[_-]?secret|session[_-]?(?:id|key)|' +
  '(?:private|access|encryption|api)[_-]?key|credit[_-]?card|pass[_-]?word|passwd|pwd|secret|token|ssn)';
// A name, also as the end of a longer one (DB_PASSWORD), its sign, and at most one line break behind the sign.
const NAMED_VALUE_RE = new RegExp(
  NAME_START + SECRET_NAME + '(\\\\*["\'])?(\\])?[ \\t]*(=>|:=|:(?!:)|=(?!=))[ \\t]*((?:\\r\\n?|\\n|(?:\\\\+[rnt])+)[ \\t]*)?' +
  '([[(][ \\t]*(?=(?:[bBuUrRfF]{1,2})?\\\\*["\']))?' + STRING_PREFIX, 'gi'
);
const NEXT_ITEM_RE = new RegExp('[ \\t]*,[ \\t]*' + STRING_PREFIX + '(?=\\\\*["\'])', 'y');
// A closing bracket ends a value only where the text around it goes on: connect(pwd=x)
const UNQUOTED_VALUE_RE = /(?:[^\x00-\x20,;&"')\]}>]+|[)\]}>]+(?![\x00-\x20,;&"'.:$`|\\([{<)\]}>]|(?<=\})@|$))+/y;
const NAME_AS_VALUE_RE = new RegExp('^(?:[A-Za-z0-9_-]*[_-])?' + SECRET_NAME + '$', 'i');
// What follows a quote that ends the text around a name: {"prompt":"PWD:","ok":true}
const BEHIND_CLOSING_QUOTE_RE = /[ \t]*(?:[,;:}\])\r\n]|\\+[nr"']|$)/y;
const NO_SECRET_RE = /^(?:true|false|null|none|nil|undefined|yes|no|str|string|bytes|int|number|bool|boolean|any|-?\d{1,2}|<[A-Za-z ._-]*>?|\$[({].*|[A-Za-z_][A-Za-z_.]*\(\))$/i;
const CALL_RE = /^[A-Za-z_][\w.]*\(/;
const CLOSING_BRACKETS = { '[': ']', '(': ')', '{': '}' };
const JSON_NUMBER_RE = /^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?$/i;
const FOLDER_RE = /[\\/~]|[A-Za-z]:[\\/]/y;

/** The places where a value in this kind of quote can end, and how many backslashes stand in front of each. */
function quoteStops(text, quote) {
  const places = [];
  const runs = [];
  let run = 0;
  for (let index = 0; index < text.length; index += 1) {
    const code = text.charCodeAt(index);
    if (code === 92) {
      run += 1;
      continue;
    }
    const isLineBreak = code === 10 || code === 13;
    // A backslash takes the character behind it along, also a line break.
    if (code === quote || (isLineBreak && run % 2 === 0)) {
      places.push(index);
      runs.push(isLineBreak ? -1 : run);
    }
    run = 0;
  }
  return { places, runs };
}

/** The same end as quotedValueEnd finds. Added values can overlap, so the text is read once for all of them. */
function stopOfValue(text, { quote, level, valueStart }, stops) {
  stops[quote] ??= quoteStops(text, quote);
  const { places, runs } = stops[quote];
  let low = 0;
  let high = places.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (places[middle] < valueStart) low = middle + 1;
    else high = middle;
  }
  for (; low < places.length; low += 1) {
    const run = runs[low];
    if (run === -1) return places[low];
    if (run < level) return places[low] - run;
    if (run % (2 * (level + 1)) === level) return places[low] - level;
  }
  return text.length;
}

/** The end of a quoted value, or -1 if the quote ends the text around it. */
function addedQuotedEnd(text, opening, stops) {
  if (matchEnd(BEHIND_CLOSING_QUOTE_RE, text, opening.valueStart) !== -1) return -1;
  const end = stopOfValue(text, opening, stops);
  if (opening.quote !== 39) return end;
  // A single quote in a JSON string does not go on into the next string.
  const value = text.slice(opening.valueStart, end);
  for (let index = value.indexOf('"'); index !== -1; index = value.indexOf('"', index + 1)) {
    const at = opening.valueStart + index;
    if (text.charCodeAt(at - 1) !== 92 && matchEnd(BEHIND_CLOSING_QUOTE_RE, text, at + 1) !== -1) return at;
  }
  return end;
}

/** Says if an unquoted value is a list, an object, a variable, a yes or no, or another name. */
function isNoSecret(text, start, end, quotedName) {
  const value = text.slice(start, Math.min(end, start + 256));
  if (NO_SECRET_RE.test(value) || !/[^[\](){}<>\\|.*?+:=-]/.test(value)) return true;
  if (quotedName && JSON_NUMBER_RE.test(value)) return true;
  const next = text.charCodeAt(skipBlanks(text, end));
  const isName = /[:=]$/.test(value) ? isQuote(next) || next === 92 || NAME_AS_VALUE_RE.test(value.slice(0, -1)) : isAssignment(next) && NAME_AS_VALUE_RE.test(value);
  if (isName) return true;
  const closing = CLOSING_BRACKETS[value[0]];
  return closing !== undefined && text[end] !== closing && !value.includes(closing) && !looksLikeCredential(text, start + 1, end);
}

function addNamedValues(text, replacement, hits, stops) {
  let covered = 0;
  for (const match of text.matchAll(NAMED_VALUE_RE)) {
    const [whole, nameQuote, bracket, sign, lineBreak, list] = match;
    let start = match.index + whole.length;
    if (start < covered) continue;
    let opening = openingQuote(text, start);
    const isFolder = /^.?pwd/i.test(whole) && matchEnd(FOLDER_RE, text, opening ? opening.valueStart : start) !== -1;
    if (isFolder || text.startsWith(replacement, start)) continue;
    if (opening) {
      while (opening) {
        const end = addedQuotedEnd(text, opening, stops);
        const behind = end === -1 ? -1 : skipBackslashes(text, end) + 1;
        // The next line can hold a name of its own: "name": "x"
        if (end <= opening.valueStart || (lineBreak && isAssignment(text.charCodeAt(skipBlanks(text, behind))))) break;
        hits.push([opening.valueStart, end]);
        const next = list ? matchEnd(NEXT_ITEM_RE, text, behind) : -1;
        opening = next === -1 ? null : openingQuote(text, next);
      }
      continue;
    }
    if (lineBreak) continue;
    let end = matchEnd(UNQUOTED_VALUE_RE, text, start);
    if (end === -1) continue;
    covered = end;
    while (end > start && text.charCodeAt(end - 1) === 92) end -= 1;
    if (end === start || isNoSecret(text, start, end, nameQuote === '"' || nameQuote === '\\"')) continue;
    // In code, a call stands behind an equals sign with blanks: a_token = next(x)
    if (sign === '=' && /[ \t]=[ \t]+$/.test(whole) && CALL_RE.test(text.slice(start, end + 1))) continue;
    // In code, => and := stand in front of all kinds of things.
    if (sign.length === 2 && !nameQuote && !bracket && (text.slice(start, end).includes('(') || !looksLikeCredential(text, start, end))) continue;
    if (text[end] !== undefined && text[end] === CLOSING_BRACKETS[text[start]]) end += 1;
    hits.push([start, end]);
  }
}

// A line break inside a header. The next line then starts with a blank.
const FOLD = '(?:\\r\\n?|\\n|(?:\\\\+[rn])+)[ \\t]+';
const ADDED_HEADER_RE = new RegExp('(?<![A-Za-z0-9])authorization(?:\\\\*["\'])?\\]?[ \\t]*(?:=>|:=|[:=])[ \\t]*(' + FOLD + ')?(?:[bu]{1,2}(?=\\\\*["\']))?', 'gi');
const ADDED_SCHEME_RE = new RegExp('([A-Za-z][A-Za-z0-9-]*)(?:(' + FOLD + ')|[ \\t]+)', 'y');
const FOLDED_PARAMETER_RE = new RegExp(FOLD + '[A-Za-z][\\w-]{0,64}[ \\t]*=', 'y');
const BRACKETED_VALUE_RE = /\[[^\s"',;\\[\]]+\]|\([^\s"',;\\()]+\)/y;
// A name with a value behind it: id: x, id = x or id=x.
const HEADER_FIELD_RE = /[A-Za-z][A-Za-z0-9]{0,23}(?:[_-][A-Za-z0-9]{1,24}){0,4}(?:[ \t]*:[ \t]*|[ \t]+=[ \t]*|=)(?![:=\s])/y;
const DATE_OR_NUMBER_RE = /^[\d.:/+TZ-]+$/;

/** Parameters can go on in the next line, which then starts with a blank. */
function parameterListEnd(text, lineEnd) {
  let end = lineEnd;
  for (;;) {
    let last = end - 1;
    while (text.charCodeAt(last) === 32 || text.charCodeAt(last) === 9) last -= 1;
    const next = text.charCodeAt(last) === 44 ? matchEnd(FOLDED_PARAMETER_RE, text, end) : -1;
    if (next === -1) return end;
    end = headerValueEnd(text, next);
  }
}

function addHeaderValues(text, replacement, hits, stops) {
  let covered = 0;
  let lineEnd = -1;
  for (const match of text.matchAll(ADDED_HEADER_RE)) {
    let start = match.index + match[0].length;
    if (start < covered || text.startsWith(replacement, start)) continue;
    const bracketEnd = matchEnd(BRACKETED_VALUE_RE, text, start);
    if (bracketEnd !== -1 && !match[1] && looksLikeCredential(text, start + 1, bracketEnd - 1)) {
      hits.push([start, bracketEnd]);
      continue;
    }
    const outer = openingQuote(text, start);
    if (outer) start = outer.valueStart;
    else if (start >= lineEnd) lineEnd = headerValueEnd(text, start);
    let end = outer ? stopOfValue(text, outer, stops) : lineEnd;
    ADDED_SCHEME_RE.lastIndex = start;
    const scheme = ADDED_SCHEME_RE.exec(text);
    const name = scheme ? scheme[1].toLowerCase() : '';
    const isPlainScheme = name === 'bearer' || name === 'basic';
    const isKnown = isPlainScheme || AUTH_TOKEN_SCHEMES.has(name) || AUTH_PARAMETER_SCHEMES.has(name);
    const isFolded = Boolean(match[1] || (scheme && scheme[2]));
    if (isFolded && !isKnown) continue;
    let cursor = scheme ? ADDED_SCHEME_RE.lastIndex : start;
    if (cursor > end) {
      if (outer) continue;
      end = headerValueEnd(text, cursor);
    }
    if (text.startsWith(replacement, cursor)) continue;
    if (AUTH_PARAMETER_SCHEMES.has(name)) {
      if (outer) continue;
      const listEnd = parameterListEnd(text, end);
      if (listEnd > end || (isFolded && text.slice(cursor, end).includes('='))) {
        hits.push([cursor, listEnd]);
        covered = listEnd;
      }
      continue;
    }
    let hasField = false;
    for (let count = 0; count < 3 && !isPlainScheme; count += 1) {
      const next = matchEnd(HEADER_FIELD_RE, text, cursor);
      if (next === -1 || next >= end) break;
      hasField = true;
      cursor = next;
    }
    const opening = isPlainScheme ? null : openingQuote(text, cursor);
    if (opening && opening.valueStart < end) {
      const stop = Math.min(addedQuotedEnd(text, opening, stops), end);
      const isValue = stop > opening.valueStart && !/\s/.test(text[opening.valueStart]) && !text.startsWith(replacement, opening.valueStart);
      if (isValue && (isKnown || hasCredential(text, opening.valueStart, stop))) hits.push([opening.valueStart, stop]);
      continue;
    }
    if (!hasField && !isFolded) continue;
    const stop = credentialEnd(text, cursor, end);
    if (stop !== -1 && looksLikeCredential(text, cursor, stop) && !DATE_OR_NUMBER_RE.test(text.slice(cursor, Math.min(stop, cursor + 64)))) {
      hits.push([cursor, stop]);
      covered = stop;
    }
  }
}

const PLAIN_SCHEME_RE = /(?<![A-Za-z0-9_])(?:bearer|basic)[ \t]+/gi;
// Some servers use other signs too, for example 12|abc. They count between two parts of the token.
const LONG_TOKEN_RE = /[A-Za-z0-9._~+/=-]+(?:[!#$%()*:<>?@[\]^`{|}]+(?!(?:bearer|basic)[ \t])[._~+/=-]*[A-Za-z0-9][A-Za-z0-9._~+/=-]*)*/iy;

function addPlainSchemeTokens(text, replacement, hits, stops) {
  for (const match of text.matchAll(PLAIN_SCHEME_RE)) {
    const start = match.index + match[0].length;
    const inHeader = hasAuthorizationHeaderContext(text, match.index);
    const opening = openingQuote(text, start);
    const from = opening ? opening.valueStart : start;
    const to = matchEnd(LONG_TOKEN_RE, text, from);
    if (to === -1) {
      if (!inHeader || opening || !'[(<{'.includes(text.charAt(start)) || text.startsWith(replacement, start)) continue;
      const stop = credentialEnd(text, start, text.length);
      if (stop > start + 1 && looksLikeCredential(text, start + 1, stop) && !/^<[A-Za-z ._-]*>?$/.test(text.slice(start, stop))) hits.push([start, stop]);
      continue;
    }
    const token = text.slice(from, to);
    if (!inHeader && !(looksLikeTokenShape(token) && (opening ? !/[^A-Za-z0-9._~+/=|-]/.test(token) : /^\d+\|/.test(token)))) continue;
    const end = opening ? addedQuotedEnd(text, opening, stops) : to;
    if (end > from) hits.push([from, end]);
  }
}

const COOKIE_PAIR_RE = /(["'])(?:set-)?cookie\1[ \t]*=>[ \t]*(?=["'])/gi;
// The Bot API of Telegram has the token in its addresses, as in /bot123456789:AA.../getMe.
const ADDED_TOKEN_RE = new RegExp('(?:' + NAME_START + '(?<!_)|(?<=\\/bot)(?=\\d))(?:glpat-[A-Za-z0-9_-]{20,}|dop_v1_[a-f0-9]{64}|\\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])', 'g');

function findAddedValues(text, replacement) {
  const hits = [];
  if (!ADDED_HINT_RE.test(text)) return hits;
  const stops = {};
  addNamedValues(text, replacement, hits, stops);
  if (/authorization/i.test(text)) addHeaderValues(text, replacement, hits, stops);
  addPlainSchemeTokens(text, replacement, hits, stops);
  for (const match of text.matchAll(COOKIE_PAIR_RE)) {
    const opening = openingQuote(text, match.index + match[0].length);
    const end = addedQuotedEnd(text, opening, stops);
    if (end > opening.valueStart) hits.push([opening.valueStart, end]);
  }
  for (const match of text.matchAll(ADDED_TOKEN_RE)) hits.push([match.index, match.index + match[0].length]);
  return hits;
}

/**
 * Matches that must not depend on runDetectors. There a mask can cover a key name, and the next
 * detector then no longer finds the value behind it. Here every detector reads the same text.
 */
function findNamedValues(text, replacement) {
  const hits = findAuthorizationHeaders(text, replacement);
  for (const spans of [findGenericKeyValues(text, replacement), findCookieHeaders(text, replacement)]) {
    for (let i = 0; i < spans.length; i += 2) if (spans[i + 1] > spans[i]) hits.push([spans[i], spans[i + 1]]);
  }
  return hits;
}

function mergeHits(hits) {
  const merged = [];
  for (const [start, end] of [...hits].sort((a, b) => a[0] - b[0] || b[1] - a[1])) {
    const last = merged[merged.length - 1];
    if (last && (start < last[1] || (start === end && start === last[1]))) last[1] = Math.max(last[1], end);
    else merged.push([start, end]);
  }
  return merged;
}

function runDetectors(doc, extraSecrets, cfg) {
  const { replacement, pii } = cfg;
  const apply = (find) => replaceSpans(doc, find(doc.text), replacement);
  // Whole caller secrets go first, because a detector could replace only part of one.
  // Short ones wait, because they could break up a token that a detector knows.
  apply((text) => findExtraSecrets(text, extraSecrets, 8).flat());
  apply(findPemBlocks);
  apply(findUrlCredentials);
  apply(findAuthSchemeTokens);
  apply((text) => findCookieHeaders(text, replacement));
  apply((text) => findGenericKeyValues(text, replacement));
  apply((text) => findPattern(text, JWT_RE));
  for (const pattern of VENDOR_TOKEN_PATTERNS) apply((text) => findPattern(text, pattern));
  apply((text) => findExtraSecrets(text, extraSecrets, 1).flat());
  if (pii.luhnCard) apply(findLuhnCards);
  if (pii.ssn) apply((text) => findPattern(text, SSN_RE, validSsn));
  if (pii.ipv4) apply((text) => findPattern(text, IPV4_RE, validIpv4));
  if (pii.email) apply((text) => findPattern(text, EMAIL_RE));
}

/** A caller secret can hold characters that a reader does not see. A very short rest would match too much. */
function visibleSecrets(cfg) {
  const secrets = [...cfg.extraSecrets];
  for (const secret of cfg.extraSecrets) {
    if (!VIEW_NEEDED_RE.test(secret)) continue;
    const view = buildView(secret, READING.WHOLE);
    if (view.removed && view.text.length >= 8) secrets.push(view.text);
  }
  return secrets;
}

function findAll(text, part) {
  const hits = [];
  for (let index = text.indexOf(part); index !== -1; index = text.indexOf(part, index + part.length)) hits.push([index, index + part.length]);
  return hits;
}

/** The places of the terminal codes that canonicalizeLine removes. */
function terminalCodes(text) {
  const codes = [];
  let index = 0;
  while (index < text.length) {
    const code = text.charCodeAt(index);
    let end = index + 1;
    if (code === 0x1b) end = scanEscapeSequence(text, index);
    else if (code >= 0x90 && code <= 0x9f) end = scanC1ControlSequence(text, index, code);
    if (code === 0x1b || end > index + 1) codes.push([index, end]);
    index = end;
  }
  return codes;
}

/**
 * The places to mask, in order and apart from each other. The detectors of the first group stand for
 * themselves. The added ones can only make the second list longer, never the first one shorter.
 */
function findPlaces(text, cfg, withAdded) {
  const { replacement } = cfg;
  const { views, hasCodes } = detectionViews(text, cfg);
  const extraSecrets = visibleSecrets(cfg);
  const doc = { text, length: text.length, starts: null, ends: null, hits: [] };
  // A detector can replace a part of a short caller secret, so note where they all are first.
  // If the text holds codes, only the views count here, so no code is part of a header value.
  const found = findExtraSecrets(text, extraSecrets, 1).concat(hasCodes ? [] : findNamedValues(text, replacement));
  // A mask from an earlier pass stays whole.
  const added = withAdded ? findAll(text, replacement).concat(hasCodes ? [] : findAddedValues(text, replacement)) : [];
  runDetectors(doc, extraSecrets, cfg);
  if (doc.text !== text || extraSecrets.length > 0) {
    // Something was found, so do it again and note where.
    Object.assign(doc, { text, starts: new Int32Array(text.length), ends: new Int32Array(text.length) });
    for (let i = 0; i < text.length; i += 1) {
      doc.starts[i] = i;
      doc.ends[i] = i + 1;
    }
    runDetectors(doc, extraSecrets, cfg);
  }
  const search = (view, foundHere, addedHere) => {
    const viewDoc = { text: view.text, length: text.length, starts: view.starts, ends: view.ends, hits: [] };
    const toOriginal = ([start, end]) => originalSpan(viewDoc, start, end);
    const note = (hits, target) => {
      for (const hit of hits) if (hit[1] > hit[0]) target.push(hit);
    };
    if (withAdded) note(findAddedValues(view.text, replacement).map(toOriginal), addedHere);
    note(findExtraSecrets(view.text, extraSecrets, 1).concat(findNamedValues(view.text, replacement)).map(toOriginal), foundHere);
    runDetectors(viewDoc, extraSecrets, cfg);
    note(viewDoc.hits, foundHere);
  };
  for (const view of views) search(view, found, added);
  if (withAdded && ENCODED_TEXT_RE.test(text) && NAMED_TEXT_RE.test(text)) search(buildDecodedView(text), added, added);
  const first = mergeHits(doc.hits.concat(found));
  return { first, all: added.length === 0 ? first : mergeHits(first.concat(added)) };
}

/** The text with its places masked and its codes removed, in pieces: what is shown, and from where to where it stands for the text. */
function maskedPieces(text, places, codes, replacement) {
  const pieces = [];
  let index = 0;
  let next = 0;
  // Copy up to end without codes. Says whether anything was there.
  const copy = (end, keep) => {
    let seen = false;
    while (index < end) {
      while (next < codes.length && codes[next][1] <= index) next += 1;
      const inCode = next < codes.length && codes[next][0] <= index;
      const stop = Math.min(end, next < codes.length ? codes[next][inCode ? 1 : 0] : end);
      if (!inCode) {
        seen = true;
        if (keep) pieces.push([text.slice(index, stop), index, stop]);
      }
      index = stop;
    }
    return seen;
  };
  for (const [start, end] of places) {
    copy(start, true);
    const hidden = start === end && next < codes.length && codes[next][0] < start && start < codes[next][1];
    if (copy(end, false) || (start === end && !hidden)) pieces.push([replacement, start, end]);
  }
  copy(text.length, true);
  return pieces;
}

/**
 * A record is read a second time after canonicalizeLine, when a line break is written out as text. An added
 * mask must not hide a name that the detectors need then, so what they find is looked up here.
 */
function secondReading(text, places, codes, cfg) {
  const chunks = [];
  const starts = [];
  const ends = [];
  for (const [shown, from, to] of maskedPieces(text, places, codes, cfg.replacement)) {
    const isCopy = to - from === shown.length && text.startsWith(shown, from);
    for (let i = 0; i < shown.length;) {
      const width = isHighSurrogate(shown.charCodeAt(i)) && isLowSurrogate(shown.charCodeAt(i + 1)) ? 2 : 1;
      const written = isCopy ? canonicalizeLine(shown.slice(i, i + width), cfg) : shown.slice(i, i + width);
      chunks.push(written);
      for (let j = 0; j < written.length; j += 1) {
        starts.push(isCopy ? from + i : from);
        ends.push(isCopy ? from + i + width : to);
      }
      i += width;
    }
  }
  const view = { starts, ends, length: text.length };
  return findPlaces(chunks.join(''), cfg, false).first.map(([start, end]) => originalSpan(view, start, end)).filter(([start, end]) => end > start);
}

/**
 * With withoutCodes set, terminal codes are removed as well. They are found in the original text, so a
 * replacement cannot turn a rest of a code into another one, or bring back text that a code hides.
 */
function redactOnce(text, cfg, withoutCodes) {
  const codes = withoutCodes ? terminalCodes(text) : [];
  const { first, all } = findPlaces(text, cfg, true);
  const places = withoutCodes && all !== first ? mergeHits(all.concat(secondReading(text, first, codes, cfg))) : all;
  if (places.length === 0 && codes.length === 0) return text;
  return maskedPieces(text, places, codes, cfg.replacement).map((piece) => piece[0]).join('');
}

/**
 * With the default mask, repeats until nothing changes, so a text that was masked before stays as it is.
 * Each pass only masks more. A mask of the caller can look like a secret itself, so it gets one pass.
 */
function redactSecretsCore(text, cfg) {
  let output = redactOnce(text, cfg, false);
  if (cfg.replacement !== DEFAULT_REPLACEMENT) return output;
  for (let pass = 0, last = text; pass < 8 && output !== last && output.includes(cfg.replacement); pass += 1) {
    last = output;
    output = redactOnce(last, cfg, false);
  }
  return output;
}

export function redactSecrets(text, options) {
  assertStringInput(text, 'text');
  const cfg = normalizeOptions(options, REDACT_OPTION_KEYS);
  return redactSecretsCore(text, cfg);
}

function sanitizeAndRedactString(text, cfg) {
  const initiallyRedacted = redactOnce(text, cfg, true);
  const canonical = canonicalizeLine(initiallyRedacted, cfg);
  const redacted = redactSecretsCore(canonical, cfg);
  return truncateCanonicalText(redacted, cfg);
}

/** A key name as a reader sees it, for comparing with sensitive names. */
function visibleKeyName(key) {
  return VIEW_NEEDED_RE.test(key) ? normalizeKeyName(buildView(key, READING.WHOLE).text) : normalizeKeyName(key);
}

/** Whether the last parts of a longer name are a built-in key name, as in db_password. */
function endsInSensitiveName(key) {
  const parts = key.split(/[-_.]+/).map(normalizeKeyName).filter((part) => part !== '');
  // No built-in name has more parts than the longest one has letters.
  for (let i = Math.max(1, parts.length - 18); i < parts.length; i += 1) {
    if (BUILTIN_SENSITIVE_KEYS.has(parts.slice(i).join(''))) return true;
  }
  return false;
}

/** The names a key can have: as given, as shown in the output, and as a reader sees it. */
function isSensitiveKey(rawKey, safeKey, cfg) {
  const visibleKey = VIEW_NEEDED_RE.test(rawKey) ? buildView(rawKey, READING.WHOLE).text : rawKey;
  return [...new Set([rawKey, safeKey, visibleKey])].some((key) => cfg.sensitiveKeys.has(normalizeKeyName(key)) || endsInSensitiveName(key));
}

function normalizeObjectPathSegment(key) {
  return normalizeKeyName(key);
}

function pathIsRedacted(path, cfg) {
  for (const redactPath of cfg.redactPaths) {
    if (redactPath.length !== path.length) continue;
    let same = true;
    for (let i = 0; i < path.length; i += 1) {
      if (redactPath[i] !== path[i]) {
        same = false;
        break;
      }
    }
    if (same) return true;
  }
  return false;
}

function isDangerousObjectKey(key) {
  return RESERVED_OBJECT_KEYS.has(key.toLowerCase());
}

function symbolDescription(symbol) {
  const description = symbol.description;
  return description === undefined ? 'Symbol()' : 'Symbol(' + description + ')';
}

function consumeNode(state) {
  state.nodes += 1;
  return state.nodes <= state.maxNodes;
}

function objectTag(value) {
  try {
    return Object.prototype.toString.call(value);
  } catch {
    return '';
  }
}

function setOutputKey(output, key, value) {
  let candidate = key;
  if (Object.prototype.hasOwnProperty.call(output, candidate)) {
    let counter = 2;
    while (Object.prototype.hasOwnProperty.call(output, candidate + ' [duplicate ' + counter + ']')) counter += 1;
    candidate = candidate + ' [duplicate ' + counter + ']';
  }
  Object.defineProperty(output, candidate, {
    value,
    enumerable: true,
    configurable: false,
    writable: false
  });
}

function sanitizeObjectKey(key, cfg) {
  return sanitizeAndRedactString(key, cfg);
}

function readOwnEnumerableKeys(value) {
  const keys = [];
  for (const key of Object.keys(value)) keys.push(key);
  for (const symbol of Object.getOwnPropertySymbols(value)) {
    try {
      if (Object.prototype.propertyIsEnumerable.call(value, symbol)) keys.push(symbol);
    } catch {
      // Ignore an unreadable symbol key. It is not copied.
    }
  }
  return keys;
}

const ERROR_STANDARD_PROPERTY_KEYS = new Set(['name', 'message', 'code', 'stack', 'errors', 'cause']);

function sanitizeErrorValue(value, depth, path, state, cfg) {
  const output = Object.create(null);
  const hidden = (key) => pathIsRedacted(path.concat(key), cfg);
  const name = typeof value.name === 'string' ? value.name : 'Error';
  const message = typeof value.message === 'string' ? value.message : '';
  setOutputKey(output, 'name', hidden('name') ? cfg.replacement : sanitizeAndRedactString(name, cfg));
  setOutputKey(output, 'message', hidden('message') ? cfg.replacement : sanitizeAndRedactString(message, cfg));
  try {
    if ('code' in value && value.code !== undefined) {
      setOutputKey(output, 'code', hidden('code') ? cfg.replacement : sanitizeValue(value.code, depth + 1, path.concat('code'), state, cfg));
    }
  } catch {
    setOutputKey(output, 'code', '[Unreadable]');
  }
  try {
    if (typeof value.stack === 'string' && value.stack.length > 0) {
      setOutputKey(output, 'stack', hidden('stack') ? cfg.replacement : sanitizeAndRedactString(value.stack, cfg));
    }
  } catch {
    setOutputKey(output, 'stack', '[Unreadable]');
  }
  try {
    if ('errors' in value) {
      const errorsValue = value.errors;
      if (errorsValue !== undefined) {
        setOutputKey(output, 'errors', hidden('errors') ? cfg.replacement : sanitizeValue(errorsValue, depth + 1, path.concat('errors'), state, cfg));
      }
    }
  } catch {
    setOutputKey(output, 'errors', '[Unreadable]');
  }
  try {
    if ('cause' in value) {
      setOutputKey(output, 'cause', hidden('cause') ? cfg.replacement : sanitizeValue(value.cause, depth + 1, path.concat('cause'), state, cfg));
    }
  } catch {
    setOutputKey(output, 'cause', '[Unreadable]');
  }
  copyEnumerableProperties(value, output, depth, path, state, cfg, ERROR_STANDARD_PROPERTY_KEYS);
  return output;
}

function sanitizeArrayValue(value, depth, path, state, cfg) {
  const output = [];
  const count = Math.min(value.length, cfg.maxArrayLength);
  for (let i = 0; i < count; i += 1) {
    if (!consumeNode(state)) {
      output.push('[Truncated]');
      continue;
    }
    const childPath = path.concat(String(i));
    output.push(pathIsRedacted(childPath, cfg) ? cfg.replacement : sanitizeValue(value[i], depth + 1, childPath, state, cfg));
  }
  if (value.length > cfg.maxArrayLength) output.push('[Truncated]');
  return output;
}

function sanitizeTypedArrayValue(value, depth, path, state, cfg) {
  const output = [];
  const count = Math.min(value.length, cfg.maxArrayLength);
  for (let i = 0; i < count; i += 1) {
    if (!consumeNode(state)) {
      output.push('[Truncated]');
      continue;
    }
    const childPath = path.concat(String(i));
    output.push(pathIsRedacted(childPath, cfg) ? cfg.replacement : sanitizeValue(value[i], depth + 1, childPath, state, cfg));
  }
  if (value.length > cfg.maxArrayLength) output.push('[Truncated]');
  return output;
}

function sanitizeMapValue(value, depth, path, state, cfg) {
  const output = [];
  let count = 0;
  for (const entry of value.entries()) {
    if (count >= cfg.maxArrayLength) break;
    count += 1;
    if (!consumeNode(state)) {
      output.push('[Truncated]');
      continue;
    }
    const safeEntryKey = sanitizeValue(entry[0], depth + 1, path.concat('key'), state, cfg);
    let keySensitive = false;
    if (typeof entry[0] === 'string') {
      keySensitive = isSensitiveKey(entry[0], typeof safeEntryKey === 'string' ? safeEntryKey : '', cfg);
    }
    output.push([
      safeEntryKey,
      keySensitive ? cfg.replacement : sanitizeValue(entry[1], depth + 1, path.concat('value'), state, cfg)
    ]);
  }
  if (value.size > cfg.maxArrayLength) output.push('[Truncated]');
  return output;
}

function sanitizeSetValue(value, depth, path, state, cfg) {
  const output = [];
  let count = 0;
  for (const entry of value.values()) {
    if (count >= cfg.maxArrayLength) break;
    count += 1;
    if (!consumeNode(state)) {
      output.push('[Truncated]');
      continue;
    }
    const childPath = path.concat(String(count - 1));
    output.push(pathIsRedacted(childPath, cfg) ? cfg.replacement : sanitizeValue(entry, depth + 1, childPath, state, cfg));
  }
  if (value.size > cfg.maxArrayLength) output.push('[Truncated]');
  return output;
}

function copyEnumerableProperties(value, output, depth, path, state, cfg, skippedSegments) {
  const keys = readOwnEnumerableKeys(value);
  const count = Math.min(keys.length, cfg.maxKeys);
  for (let position = 0; position < count; position += 1) {
    const rawKey = keys[position];
    const keyText = typeof rawKey === 'symbol' ? symbolDescription(rawKey) : rawKey;
    if (isDangerousObjectKey(keyText)) continue;
    const safeKey = sanitizeObjectKey(keyText, cfg);
    if (isDangerousObjectKey(safeKey)) continue;

    const rawSegment = normalizeObjectPathSegment(keyText);
    const safeSegment = normalizeObjectPathSegment(safeKey);
    if (skippedSegments !== undefined && (skippedSegments.has(keyText) || skippedSegments.has(safeKey))) continue;
    const childPath = path.concat(safeSegment);
    const visibleSegment = visibleKeyName(keyText);
    const sensitive = isSensitiveKey(keyText, safeKey, cfg) ||
      [...new Set([rawSegment, safeSegment, visibleSegment])].some((segment) => pathIsRedacted(path.concat(segment), cfg));
    let child;
    if (sensitive) {
      child = cfg.replacement;
    } else {
      if (!consumeNode(state)) {
        child = '[Truncated]';
      } else {
        try {
          child = sanitizeValue(value[rawKey], depth + 1, childPath, state, cfg);
        } catch {
          child = '[Unreadable]';
        }
      }
    }
    setOutputKey(output, safeKey, child);
  }
  if (keys.length > cfg.maxKeys) setOutputKey(output, '[truncated]', String(keys.length - cfg.maxKeys) + ' more');
}

function sanitizePlainObjectValue(value, depth, path, state, cfg) {
  const output = Object.create(null);
  copyEnumerableProperties(value, output, depth, path, state, cfg);
  return output;
}

function sanitizeContainer(value, depth, path, state, cfg) {
  if (depth > cfg.maxDepth) return '[MaxDepth]';
  if (state.stack.has(value)) return '[Circular]';
  if (!consumeNode(state)) return '[Truncated]';
  state.stack.add(value);
  try {
    const tag = objectTag(value);
    if (value instanceof Error || tag === '[object Error]' || tag === '[object DOMException]') {
      return sanitizeErrorValue(value, depth, path, state, cfg);
    }
    if (value instanceof Date || tag === '[object Date]') {
      try {
        const time = value.getTime();
        return Number.isFinite(time) ? value.toISOString() : '[Invalid Date]';
      } catch {
        return '[Invalid Date]';
      }
    }
    if (typeof URL !== 'undefined' && value instanceof URL) {
      try {
        return sanitizeAndRedactString(value.href, cfg);
      } catch {
        return '[Unreadable URL]';
      }
    }
    if (Array.isArray(value)) return sanitizeArrayValue(value, depth, path, state, cfg);
    if (value instanceof Map || tag === '[object Map]') return sanitizeMapValue(value, depth, path, state, cfg);
    if (value instanceof Set || tag === '[object Set]') return sanitizeSetValue(value, depth, path, state, cfg);
    if (ArrayBuffer.isView(value)) {
      if (value instanceof DataView || tag === '[object DataView]') return '[DataView]';
      return sanitizeTypedArrayValue(value, depth, path, state, cfg);
    }
    return sanitizePlainObjectValue(value, depth, path, state, cfg);
  } catch {
    return '[Unreadable]';
  } finally {
    state.stack.delete(value);
  }
}

function sanitizeValue(value, depth, path, state, cfg) {
  if (value === null) return null;
  const type = typeof value;
  if (type === 'string') return sanitizeAndRedactString(value, cfg);
  if (type === 'number') return Number.isFinite(value) ? value : String(value);
  if (type === 'boolean') return value;
  if (type === 'undefined') return null;
  if (type === 'bigint') return value.toString() + 'n';
  if (type === 'symbol') return sanitizeAndRedactString(symbolDescription(value), cfg);
  if (type === 'function') {
    let name = '';
    try {
      name = typeof value.name === 'string' && value.name.length > 0 ? ' ' + value.name : '';
    } catch {
      name = '';
    }
    return sanitizeAndRedactString('[Function' + name + ']', cfg);
  }
  if (type === 'object') return sanitizeContainer(value, depth, path, state, cfg);
  return '[Unsupported]';
}

function sanitizeRecordCore(record, cfg) {
  const state = { nodes: 0, maxNodes: cfg.maxNodes, stack: new Set() };
  return sanitizeValue(record, 0, [], state, cfg);
}

export function sanitizeLogRecord(record, options) {
  const cfg = normalizeOptions(options, RECORD_OPTION_KEYS);
  return sanitizeRecordCore(record, cfg);
}

function utf8Length(text) {
  let length = 0;
  for (let i = 0; i < text.length; i += 1) {
    const first = text.charCodeAt(i);
    if (isHighSurrogate(first) && i + 1 < text.length && isLowSurrogate(text.charCodeAt(i + 1))) {
      length += 4;
      i += 1;
    } else if (first < 0x80) {
      length += 1;
    } else if (first < 0x800) {
      length += 2;
    } else {
      length += 3;
    }
  }
  return length;
}

function timestampString(value) {
  if (value === undefined) return new Date().toISOString();
  if (typeof value === 'string') return value;
  if (typeof value === 'number') return new Date(value).toISOString();
  return value.toISOString();
}

function containsLineBreak(text) {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 10 || code === 13 || code === 0x85 || code === 0x2028 || code === 0x2029) return true;
  }
  return false;
}

function formatJsonCore(level, message, meta, hasMeta, cfg) {
  assertStringInput(level, 'level');
  assertStringInput(message, 'message');
  const safeLevel = sanitizeAndRedactString(level, cfg);
  if (safeLevel.length === 0) invalidInput('level must not sanitize to an empty string');
  const safeMessage = sanitizeAndRedactString(message, cfg);
  const timestampCfg = cfg.maxLength >= 128 ? cfg : Object.freeze({ ...cfg, maxLength: 128 });
  const safeTimestamp = sanitizeAndRedactString(timestampString(cfg.timestamp), timestampCfg);
  if (safeTimestamp.length === 0) invalidOptions('timestamp must not sanitize to an empty string', 'timestamp');

  const entry = Object.create(null);
  entry.ts = safeTimestamp;
  entry.level = safeLevel;
  entry.msg = safeMessage;
  if (hasMeta) entry.meta = sanitizeRecordCore(meta, cfg);

  const output = JSON.stringify(entry);
  const bytes = utf8Length(output);
  if (bytes > cfg.maxOutputBytes) {
    fail(CODE.LIMIT_EXCEEDED, 'serialized log entry exceeds maxOutputBytes', { limit: cfg.maxOutputBytes, actual: bytes });
  }
  if (containsLineBreak(output)) {
    fail(CODE.OUTPUT_INVARIANT, 'serialized log entry contains a line break');
  }
  return output;
}

export function formatSafeJsonLog(level, message, meta, options) {
  const hasMeta = arguments.length >= 3;
  const cfg = normalizeOptions(options, JSON_OPTION_KEYS);
  return formatJsonCore(level, message, meta, hasMeta, cfg);
}

function mergeAndNormalize(baseOptions, overrides, allowedKeys) {
  if (overrides === undefined) return normalizeOptions(baseOptions, ALL_OPTION_KEYS);
  const input = optionsObject(overrides, 'overrides');
  assertKnownKeys(input, allowedKeys);
  return normalizeOptions({ ...baseOptions, ...input }, ALL_OPTION_KEYS);
}

function sanitizeConsoleArgument(value, cfg) {
  if (typeof value === 'string') return sanitizeAndRedactString(value, cfg);
  if (value === null || typeof value === 'number' || typeof value === 'boolean' || typeof value === 'undefined') return value;
  return sanitizeRecordCore(value, cfg);
}

function wrapConsoleWithConfig(target, baseOptions, baseCfg) {
  const consoleTarget = target === undefined ? globalThis.console : target;
  if (!isObjectLike(consoleTarget)) invalidInput('console target must be an object');
  const fallback = consoleTarget.log;
  if (typeof fallback !== 'function') invalidInput('console target must provide a log function');
  const wrapped = {};
  for (const method of CONSOLE_METHODS) {
    const fn = typeof consoleTarget[method] === 'function' ? consoleTarget[method] : fallback;
    wrapped[method] = (...args) => {
      const cfg = baseCfg;
      fn.call(consoleTarget, ...args.map((value) => sanitizeConsoleArgument(value, cfg)));
    };
  }
  return Object.freeze(wrapped);
}

function cloneOptionInput(input) {
  const output = { ...input };
  if (Array.isArray(input.extraSecrets)) output.extraSecrets = Object.freeze([...input.extraSecrets]);
  if (Array.isArray(input.sensitiveKeys)) output.sensitiveKeys = Object.freeze([...input.sensitiveKeys]);
  if (Array.isArray(input.redactPaths)) {
    output.redactPaths = Object.freeze(input.redactPaths.map((entry) => Array.isArray(entry) ? Object.freeze([...entry]) : entry));
  }
  if (input.pii !== undefined && isObjectLike(input.pii) && !Array.isArray(input.pii)) output.pii = Object.freeze({ ...input.pii });
  return Object.freeze(output);
}

export function createLogCage(options) {
  const inputOptions = optionsObject(options, 'options');
  assertKnownKeys(inputOptions, ALL_OPTION_KEYS);
  const baseOptions = cloneOptionInput(inputOptions);
  const baseCfg = normalizeOptions(baseOptions, ALL_OPTION_KEYS);

  const guard = {
    line(input, overrides) {
      assertStringInput(input, 'input');
      const cfg = overrides === undefined ? baseCfg : mergeAndNormalize(baseOptions, overrides, LINE_OPTION_KEYS);
      return sanitizeLineCore(input, cfg);
    },
    redact(text, overrides) {
      assertStringInput(text, 'text');
      const cfg = overrides === undefined ? baseCfg : mergeAndNormalize(baseOptions, overrides, REDACT_OPTION_KEYS);
      return redactSecretsCore(text, cfg);
    },
    record(record, overrides) {
      const cfg = overrides === undefined ? baseCfg : mergeAndNormalize(baseOptions, overrides, RECORD_OPTION_KEYS);
      return sanitizeRecordCore(record, cfg);
    },
    json(level, message, meta, overrides) {
      const hasMeta = arguments.length >= 3;
      const cfg = overrides === undefined ? baseCfg : mergeAndNormalize(baseOptions, overrides, JSON_OPTION_KEYS);
      return formatJsonCore(level, message, meta, hasMeta, cfg);
    },
    wrapConsole(target) {
      return wrapConsoleWithConfig(target, baseOptions, baseCfg);
    }
  };
  return Object.freeze(guard);
}

const logcage = Object.freeze({
  CODE,
  LogCageError,
  sanitizeLogLine,
  redactSecrets,
  sanitizeLogRecord,
  formatSafeJsonLog,
  createLogCage
});

export default logcage;
