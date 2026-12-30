// @ts-check
// Plain CommonJS JavaScript, type-checked with checkJs. A literal require()
// call must pick up types/index.d.cts the same way an editor would for a
// JavaScript consumer. It is type-checked only and never executed.

'use strict';

const { createLogCage, formatSafeJsonLog, sanitizeLogLine } = require('logcage');
const logcage = require('logcage');

/** @type {string} */
const line = sanitizeLogLine('a\nb', { mode: 'strip' });

/** @type {string} */
const jsonTwo = formatSafeJsonLog('info', 'message');

/** @type {string} */
const jsonFour = logcage.formatSafeJsonLog('info', 'message', { a: 1 }, { timestamp: 0 });

/** @type {import('logcage').WrappedConsole} */
const wrapped = createLogCage({ maxLength: 32 }).wrapConsole({ log: () => undefined });
wrapped.error('e');

/** @type {import('logcage').WrappedConsole} */
const wrappedDefault = createLogCage().wrapConsole();
wrappedDefault.trace();

// @ts-expect-error mode only accepts escape or strip
sanitizeLogLine('x', { mode: 'remove' });

// @ts-expect-error message is required
formatSafeJsonLog('info');

// @ts-expect-error a target without log is not ConsoleLike
createLogCage().wrapConsole({ info: () => undefined });

void line;
void jsonTwo;
void jsonFour;
