# Changelog

This project follows [Semantic Versioning](https://semver.org/). Versions before 1.0.2 are described in the commit history.

## Unreleased

### Added

- A strict TypeScript compile fixture in `tests/types` checks the published declarations for `import` and `require`, including every exported function, every option and the `formatSafeJsonLog` and `LogCage.json` overloads. Run it with `npm run check:types`. CI runs it with TypeScript 5.9.3 and 7.1.2. TypeScript is fetched for the check only and is not a package dependency.

## 1.0.5 - 2026-12-26

### Fixed

- TypeScript now resolves the CommonJS declarations for `require` and keeps the ES module declarations for imports.
- The README quick start example now uses a literal user agent, so it runs as written.

## 1.0.4 - 2026-12-24

### Security

- A Telegram bot token inside the address of its API stayed readable, for example `https://api.telegram.org/bot123456789:AA.../sendMessage`. Look again at logs that hold such an address, and replace the token.

## 1.0.3 - 2026-12-24

### Security

In these cases a secret could stay readable. Look again at logs that hold one of them, and replace the secret:

- An `Authorization` header with the credential in quotes behind the scheme, for example `Authorization: Token "..."`, or in brackets behind `Bearer`.
- A `Bearer` or `Basic` token that holds a sign such as `|`, for example `Bearer 12|...` as Laravel Sanctum makes them.
- An `Authorization` header with a name in front of the credential, for example `Authorization: Token user: ...`. Only the name was masked.
- An `Authorization` header that goes on in the next line, when that line starts with a blank and the line before ends with the scheme: a credential behind a known scheme, and the parameters of `Digest` and similar schemes.
- A value in quotes on the line below its key name.
- A value in quotes behind the signs of other languages: `"password"=>"..."` (Ruby, PHP), `password := "..."` (Go), `b'password': b'...'` (Python), a list such as `"password": ["..."]`, and `"Cookie"=>"..."`. Also `[password] => ...`.
- The key names `pwd`, `access_key`, `session_key`, `encryption_key`, `csrf_token` and `xsrf_token` in text. In records they were already covered.
- Longer names that end in a key name, for example `DB_PASSWORD=...` and `stripe-api-key: ...`, in text and in records. The end counts, so `next_page_token` is masked and `TOKEN_COUNT` is not.
- Text that is percent-encoded, for example an address inside another address: `?next=https%3A%2F%2Fa.test%2F%3Ftoken%3D...`.
- GitLab (`glpat-`) and DigitalOcean (`dop_v1_`) tokens, and Telegram bot tokens of the form `123456789:AA...`.

### Changed

- The detectors of 1.0.2 are unchanged. The new ones run beside them and only add masks.
- Masking a text a second time with the default mask changes nothing.
- `Authorization: [...]` gives `Authorization: [REDACTED]`, without a doubled bracket.
- Lines that hold a secret take two to four times as long as before, because they are read again after masking. Other lines take about as long as before.

## 1.0.2 - 2026-12-24

### Security

Everybody who masks coloured logs or log lines that hold JSON text should upgrade. In these cases a secret, or part of one, could stay readable in the output of `redactSecrets`, `sanitizeLogRecord`, `formatSafeJsonLog` and the guard from `createLogCage`:

- Terminal colour, cursor or hyperlink codes, or invisible characters, stood in front of the secret or inside it.
- The secret came right after a line break or tab that was written out as text, such as `\n` in a JSON string, or after a percent-encoded character.
- The secret was a quoted value in JSON that was itself inside a JSON string.
- The secret was in an `Authorization` or `Proxy-Authorization` header with a scheme other than Bearer or Basic, for example Digest.
- The name of a sensitive key in a record held both codes and invisible characters.
- A custom `replacement` held a dollar sign followed by a special character.
- Two caller secrets overlapped in the text, or a short one overlapped with another match.

Look again at logs that were cleaned with an earlier version before you share them, and replace any secret that is still readable in one.

One case is not covered: a terminal code that is cut off inside a secret can leave the secret readable.

### Changed

- A code inside a masked secret is removed with it.
- `Authorization` headers with an unknown scheme, or without one, are masked when the value looks like a token. In doubt it is masked, so some harmless values are too, for example a date, a path or `insufficient_scope`. Ordinary words such as `required.` or `role-based` stay.
- Coloured text is masked like plain text. For example, `token: expired` was already masked in plain text, and now also with colour codes around it.
- Quotes with backslashes in front of them, as in JSON inside a JSON string, are read as quotes. The mask replaces the text between them, and the quotes stay.
- In a record, the lines after a `Cookie` header at the start of the text are kept. Before, they were replaced together with the cookie.
- Masking is faster, for plain and for coloured text.
