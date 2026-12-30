// Strict compile fixture for the CommonJS entry point.
// A .cts file is always CommonJS, so the self-reference below resolves
// through exports["."].require.types, which is types/index.d.cts.
// It is type-checked only and never executed.

import logcage = require('logcage');
import type {
  ConsoleLike,
  FormatSafeJsonLogOptions,
  LogCage,
  LogCageErrorCode,
  WrappedConsole
} from 'logcage';

const {
  CODE,
  LogCageError,
  sanitizeLogLine,
  redactSecrets,
  sanitizeLogRecord,
  formatSafeJsonLog,
  createLogCage
} = logcage;

// cjs/index.cjs sets module.exports.default = module.exports, so the default
// member carries the same API as the require() result.
assertType<Equal<typeof logcage.default.createLogCage, typeof createLogCage>>();
assertType<Equal<typeof logcage.default.formatSafeJsonLog, typeof formatSafeJsonLog>>();
assertType<Equal<typeof logcage.default.CODE, typeof CODE>>();

// CODE and LogCageError
assertType<Equal<(typeof CODE)[keyof typeof CODE], LogCageErrorCode>>();
const error = new LogCageError(CODE.INVALID_OPTIONS, 'reason', { field: 'mode' });
assertType<Equal<typeof error.name, 'LogCageError'>>();
const asError: Error = error;
void asError;

// Every exported function
const line = sanitizeLogLine('a\nb', { mode: 'escape', maxLength: 64, truncationMarker: '...' });
const redacted = redactSecrets('token=abc', { replacement: '*', extraSecrets: ['x'], pii: { email: true } });
const record = sanitizeLogRecord({ a: 1 }, { maxDepth: 2, redactPaths: [['a']] });
assertType<Equal<typeof line, string>>();
assertType<Equal<typeof redacted, string>>();
assertType<Equal<typeof record, unknown>>();

// formatSafeJsonLog overloads through require()
const options: FormatSafeJsonLogOptions = { timestamp: new Date(0), maxOutputBytes: 1024 };
const jsonTwo = formatSafeJsonLog('info', 'message');
const jsonThree = formatSafeJsonLog('info', 'message', { a: 1 });
const jsonFour = formatSafeJsonLog('info', 'message', { a: 1 }, options);
assertType<Equal<typeof jsonTwo, string>>();
assertType<Equal<typeof jsonThree, string>>();
assertType<Equal<typeof jsonFour, string>>();
// @ts-expect-error message is required
formatSafeJsonLog('info');
// @ts-expect-error timestamp must be a string, number or Date
formatSafeJsonLog('info', 'message', null, { timestamp: true });

// createLogCage().wrapConsole() through require()
const cage: LogCage = createLogCage({ maxLength: 16, pii: { ipv4: true } });
const wrappedDefault = createLogCage().wrapConsole();
const target: ConsoleLike = { log: () => undefined };
const wrapped = cage.wrapConsole(target);
assertType<Equal<typeof wrappedDefault, WrappedConsole>>();
assertType<Equal<typeof wrapped, WrappedConsole>>();
assertType<Equal<ReturnType<typeof wrapped.log>, void>>();
assertType<Equal<ReturnType<typeof wrapped.trace>, void>>();
wrapped.warn('w', 1);
const cageJsonTwo: string = cage.json('debug', 'message');
const cageJsonFour: string = cage.json('debug', 'message', {}, options);
// @ts-expect-error a target without log is not ConsoleLike
cage.wrapConsole({ warn: () => undefined });
// @ts-expect-error createLogCage rejects unknown options
createLogCage({ colour: true });

void cageJsonTwo;
void cageJsonFour;
