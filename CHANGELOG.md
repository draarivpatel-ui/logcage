# Changelog

This project follows [Semantic Versioning](https://semver.org/). Versions before 1.0.2 are described in the commit history.

## Unreleased

### Security

In these cases a secret could stay readable. Look again at logs that hold one of them, and replace the secret:

- An `Authorization` header with the credential in quotes behind the scheme, for example `Authorization: Token "..."`, or in brackets behind `Bearer`.
- A `Bearer` or `Basic` token that holds a sign such as `|`, for example `Bearer 12|...` as Laravel Sanctum makes them. Only the part in front of the sign was masked.
- An `Authorization` header with a name in front of the credential, for example `Authorization: Token user: ...`. The name was masked instead.
- A value on the line below its key name or header name, a key name that is broken over two lines, and a terminal code that is cut off right in front of `:` or `=`. A word on the next line is only masked when it looks like a credential or is in quotes, and is not a field of its own. Parameters of `Digest` and similar schemes are masked over all their lines.
- A value behind the signs of other languages: `"password"=>"..."` (Ruby, PHP), `password := "..."` (Go), `[password] => ...`, `token == "..."`, `b'password': b'...'` (Python) and a list such as `"password": ["..."]`. Only a part of the sign was masked. The same for `"Cookie"=>"..."`.
- The key names `pwd`, `access_key`, `session_key`, `encryption_key`, `csrf_token` and `xsrf_token` in text. In records they were already covered. `PWD=/home/bob` is a folder and stays.
- Longer names that end in a key name behind `_`, for example `DB_PASSWORD=...` and `STRIPE_API_KEY: ...`, in text, and behind any separator in records. The end counts, so `next_page_token` is masked and `TOKEN_COUNT` is not.
- Text that is percent-encoded, for example an address inside another address: `?next=https%3A%2F%2Fa.test%2F%3Ftoken%3D...`.
- GitLab (`glpat-`), DigitalOcean (`dop_v1_`) and Telegram bot tokens.

### Changed

- `Authorization: [...]` gives `Authorization: [REDACTED]`, without a doubled bracket. Round brackets around a value stay in pairs.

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
