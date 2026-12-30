// Strict compile fixture for the ESM entry point.
// The package is "type": "module", so this file is an ES module and the
// self-reference below resolves through exports["."].import.types,
// which is types/index.d.ts. It is type-checked only and never executed.

import logcage, {
  CODE,
  LogCageError,
  sanitizeLogLine,
  redactSecrets,
  sanitizeLogRecord,
  formatSafeJsonLog,
  createLogCage
} from 'logcage';
import type {
  ConsoleLike,
  FormatSafeJsonLogOptions,
  LogCage,
  LogCageErrorCode,
  LogCageOptions,
  PiiRedactionOptions,
  RedactPath,
  RedactSecretsOptions,
  SanitizeLogLineOptions,
  SanitizeLogRecordOptions,
  SanitizeMode,
  WrappedConsole
} from 'logcage';

// ---------------------------------------------------------------------------
// Default export carries exactly the named exports.

assertType<Equal<typeof logcage.CODE, typeof CODE>>();
assertType<Equal<typeof logcage.LogCageError, typeof LogCageError>>();
assertType<Equal<typeof logcage.sanitizeLogLine, typeof sanitizeLogLine>>();
assertType<Equal<typeof logcage.redactSecrets, typeof redactSecrets>>();
assertType<Equal<typeof logcage.sanitizeLogRecord, typeof sanitizeLogRecord>>();
assertType<Equal<typeof logcage.formatSafeJsonLog, typeof formatSafeJsonLog>>();
assertType<Equal<typeof logcage.createLogCage, typeof createLogCage>>();
assertType<Equal<keyof typeof logcage,
  'CODE' | 'LogCageError' | 'sanitizeLogLine' | 'redactSecrets' |
  'sanitizeLogRecord' | 'formatSafeJsonLog' | 'createLogCage'>>();
// @ts-expect-error the default export object is readonly
logcage.sanitizeLogLine = sanitizeLogLine;

// ---------------------------------------------------------------------------
// CODE and LogCageError

assertType<Equal<typeof CODE.INVALID_INPUT, 'ERR_LOGCAGE_INVALID_INPUT'>>();
assertType<Equal<typeof CODE.INVALID_OPTIONS, 'ERR_LOGCAGE_INVALID_OPTIONS'>>();
assertType<Equal<typeof CODE.LIMIT_EXCEEDED, 'ERR_LOGCAGE_LIMIT_EXCEEDED'>>();
assertType<Equal<typeof CODE.OUTPUT_INVARIANT, 'ERR_LOGCAGE_OUTPUT_INVARIANT'>>();
assertType<Equal<(typeof CODE)[keyof typeof CODE], LogCageErrorCode>>();
// @ts-expect-error CODE is readonly
CODE.INVALID_INPUT = 'ERR_LOGCAGE_INVALID_INPUT';

const minimalError = new LogCageError(CODE.INVALID_INPUT, 'reason');
const detailedError = new LogCageError('ERR_CUSTOM', 'reason', { field: 'maxLength', limit: 1, actual: 2 });
const asError: Error = detailedError;
assertType<Equal<typeof minimalError.name, 'LogCageError'>>();
assertType<Equal<typeof minimalError.code, LogCageErrorCode | string>>();
assertType<Equal<typeof minimalError.reason, string>>();
assertType<Equal<typeof detailedError.field, string | undefined>>();
assertType<Equal<typeof detailedError.limit, number | undefined>>();
assertType<Equal<typeof detailedError.actual, number | undefined>>();
const errorJson = detailedError.toJSON();
assertType<Equal<typeof errorJson, {
  name: string;
  code: string;
  reason: string;
  message: string;
  field?: string;
  limit?: number;
  actual?: number;
}>>();
// @ts-expect-error error fields are readonly
minimalError.code = CODE.LIMIT_EXCEEDED;
// @ts-expect-error details.limit must be a number
new LogCageError(CODE.LIMIT_EXCEEDED, 'reason', { limit: '1' });
void asError;

// ---------------------------------------------------------------------------
// Complete option surface. Each key list is pinned, so adding or removing an
// option in types/index.d.ts without updating this fixture fails to compile.

assertType<Equal<SanitizeMode, 'escape' | 'strip'>>();
assertType<Equal<RedactPath, string | readonly string[]>>();
assertType<Equal<LogCageOptions, FormatSafeJsonLogOptions>>();

assertType<Equal<keyof SanitizeLogLineOptions, 'mode' | 'maxLength' | 'truncationMarker'>>();
assertType<Equal<keyof PiiRedactionOptions, 'email' | 'luhnCard' | 'ssn' | 'ipv4'>>();
assertType<Equal<keyof RedactSecretsOptions, 'replacement' | 'extraSecrets' | 'pii'>>();
assertType<Equal<keyof SanitizeLogRecordOptions,
  keyof SanitizeLogLineOptions | keyof RedactSecretsOptions |
  'maxDepth' | 'maxKeys' | 'maxArrayLength' | 'maxNodes' | 'sensitiveKeys' | 'redactPaths'>>();
assertType<Equal<keyof FormatSafeJsonLogOptions,
  keyof SanitizeLogRecordOptions | 'timestamp' | 'maxOutputBytes'>>();

const piiOptions: Required<PiiRedactionOptions> = { email: true, luhnCard: true, ssn: true, ipv4: true };

const lineOptions: Required<SanitizeLogLineOptions> = {
  mode: 'strip',
  maxLength: 128,
  truncationMarker: '[cut]'
};

const redactOptions: Required<RedactSecretsOptions> = {
  replacement: '[hidden]',
  extraSecrets: ['synthetic-secret-value'],
  pii: piiOptions
};

const recordOptions: Required<SanitizeLogRecordOptions> = {
  ...lineOptions,
  ...redactOptions,
  maxDepth: 4,
  maxKeys: 50,
  maxArrayLength: 50,
  maxNodes: 500,
  sensitiveKeys: ['sessionId'],
  redactPaths: ['user.profile.token', ['headers', 'x-api-key']]
};

const jsonOptions: Required<FormatSafeJsonLogOptions> = {
  ...recordOptions,
  timestamp: '2026-01-01T00:00:00.000Z',
  maxOutputBytes: 4096
};

// Readonly arrays are accepted wherever the declarations say readonly.
const frozenSecrets: readonly string[] = Object.freeze(['synthetic']);
const frozenPaths: readonly RedactPath[] = Object.freeze(['a.b', Object.freeze(['c', 'd'])]);
redactSecrets('text', { extraSecrets: frozenSecrets });
sanitizeLogRecord({}, { redactPaths: frozenPaths, sensitiveKeys: frozenSecrets });

// Every timestamp form is accepted.
formatSafeJsonLog('info', 'x', null, { timestamp: '2026-01-01T00:00:00.000Z' });
formatSafeJsonLog('info', 'x', null, { timestamp: 1767225600000 });
formatSafeJsonLog('info', 'x', null, { timestamp: new Date(0) });

// Invalid option values are rejected.
// @ts-expect-error mode only accepts escape or strip
sanitizeLogLine('x', { mode: 'remove' });
// @ts-expect-error maxLength must be a number
sanitizeLogLine('x', { maxLength: '10' });
// @ts-expect-error unknown options are rejected
sanitizeLogLine('x', { maxDepth: 1 });
// @ts-expect-error extraSecrets must be strings
redactSecrets('x', { extraSecrets: [1] });
// @ts-expect-error pii detectors are booleans
redactSecrets('x', { pii: { email: 'yes' } });
// @ts-expect-error unknown pii detectors are rejected
redactSecrets('x', { pii: { phone: true } });
// @ts-expect-error redactPaths segments must be strings
sanitizeLogRecord({}, { redactPaths: [[1]] });
// @ts-expect-error timestamp must be a string, number or Date
formatSafeJsonLog('info', 'x', null, { timestamp: true });
// @ts-expect-error record options do not accept maxOutputBytes
sanitizeLogRecord({}, { maxOutputBytes: 1 });

// ---------------------------------------------------------------------------
// Exported functions

const line: string = sanitizeLogLine('a\nb');
const lineWithOptions = sanitizeLogLine('a\nb', lineOptions);
assertType<Equal<typeof lineWithOptions, string>>();
// @ts-expect-error input must be a string
sanitizeLogLine(1);

const redacted = redactSecrets('token=abc', redactOptions);
assertType<Equal<typeof redacted, string>>();
redactSecrets('token=abc');

const record = sanitizeLogRecord({ password: 'x' }, recordOptions);
assertType<Equal<typeof record, unknown>>();
sanitizeLogRecord(42);

// formatSafeJsonLog overloads: two, three and four arguments.
const jsonTwo = formatSafeJsonLog('info', 'message');
const jsonThree = formatSafeJsonLog('info', 'message', { a: 1 });
const jsonFour = formatSafeJsonLog('info', 'message', { a: 1 }, jsonOptions);
const jsonUndefinedMeta = formatSafeJsonLog('info', 'message', undefined, jsonOptions);
assertType<Equal<typeof jsonTwo, string>>();
assertType<Equal<typeof jsonThree, string>>();
assertType<Equal<typeof jsonFour, string>>();
assertType<Equal<typeof jsonUndefinedMeta, string>>();
// Parameters<> sees the last overload: meta is required there, options optional.
type JsonParameters = Parameters<typeof formatSafeJsonLog>;
assertType<Equal<JsonParameters['length'], 3 | 4>>();
assertType<Equal<JsonParameters[2], unknown>>();
assertType<Equal<NonNullable<JsonParameters[3]>, FormatSafeJsonLogOptions>>();
// @ts-expect-error message is required
formatSafeJsonLog('info');
// @ts-expect-error level must be a string
formatSafeJsonLog(30, 'message');
// @ts-expect-error at most four arguments
formatSafeJsonLog('info', 'message', {}, {}, {});

// ---------------------------------------------------------------------------
// createLogCage and the LogCage instance

const defaultCage = createLogCage();
const cage: LogCage = createLogCage(jsonOptions);
assertType<Equal<typeof defaultCage, LogCage>>();
// @ts-expect-error createLogCage rejects unknown options
createLogCage({ colour: true });

assertType<Equal<ReturnType<LogCage['line']>, string>>();
assertType<Equal<ReturnType<LogCage['redact']>, string>>();
assertType<Equal<ReturnType<LogCage['record']>, unknown>>();
assertType<Equal<ReturnType<LogCage['wrapConsole']>, WrappedConsole>>();

const cageLine: string = cage.line('x', lineOptions);
const cageRedacted: string = cage.redact('x', redactOptions);
const cageRecord: unknown = cage.record({}, recordOptions);
const cageJsonTwo: string = cage.json('warn', 'message');
const cageJsonFour: string = cage.json('warn', 'message', { a: 1 }, jsonOptions);
// @ts-expect-error LogCage.json requires a message
cage.json('warn');
// @ts-expect-error LogCage.line takes line options only
cage.line('x', { maxDepth: 1 });

// wrapConsole with no target and with a minimal ConsoleLike target.
const wrappedDefault = createLogCage().wrapConsole();
const minimalTarget: ConsoleLike = { log: (..._args: unknown[]) => undefined };
const fullTarget: Required<ConsoleLike> = {
  log: () => 1,
  info: () => 'ignored',
  warn: () => undefined,
  error: () => null,
  debug: () => true,
  trace: () => ({})
};
const wrapped = cage.wrapConsole(minimalTarget);
cage.wrapConsole(fullTarget);
assertType<Equal<typeof wrappedDefault, WrappedConsole>>();
assertType<Equal<typeof wrapped, WrappedConsole>>();
assertType<Equal<keyof WrappedConsole, 'log' | 'info' | 'warn' | 'error' | 'debug' | 'trace'>>();
assertType<Equal<keyof ConsoleLike, keyof WrappedConsole>>();

// Every wrapped method exists, accepts any arguments and returns void,
// even when the target only implements log.
assertType<Equal<ReturnType<typeof wrapped.log>, void>>();
assertType<Equal<ReturnType<typeof wrapped.info>, void>>();
assertType<Equal<ReturnType<typeof wrapped.warn>, void>>();
assertType<Equal<ReturnType<typeof wrapped.error>, void>>();
assertType<Equal<ReturnType<typeof wrapped.debug>, void>>();
assertType<Equal<ReturnType<typeof wrapped.trace>, void>>();
wrapped.log('message', { a: 1 }, 2, null);
wrapped.info();
wrapped.warn('w');
wrapped.error(new Error('e'));
wrapped.debug(1n);
wrapped.trace(Symbol('s'));

// @ts-expect-error a target without log is not ConsoleLike
cage.wrapConsole({ info: () => undefined });
// @ts-expect-error wrapConsole takes a console-like object
cage.wrapConsole('console');

void line;
void cageLine;
void cageRedacted;
void cageRecord;
void cageJsonTwo;
void cageJsonFour;
