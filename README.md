# crlfcheck

Audit code text for CRLF injection / HTTP response-splitting shapes:

- header values built by concatenating or interpolating request input
- `writeHead()` headers built from request input
- `redirect()` targets built from request input
- literal CR/LF escapes inside header-setting calls
- `Content-Disposition` filenames built from request input
- self-declared examples/fixtures

## Run

Node 20+, no dependencies:

```sh
node bin/crlfcheck.js check <file>
node bin/crlfcheck.js check <file> --json --fail-on-high
node bin/crlfcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| C001 | high | `setHeader`/`appendHeader`/`addHeader` call contains template interpolation or `+` concatenation with request input |
| C002 | high | `writeHead` call contains interpolation or concatenation with request input |
| C003 | medium | `redirect`/`forward` call contains interpolation or concatenation with request input |
| C004 | medium | `setHeader`/`appendHeader`/`addHeader`/`writeHead` call includes literal `\r\n`, `\n`, or `\r` escapes |
| C005 | medium | a line with `Content-Disposition` interpolates or concatenates request input |
| C006 | low | file declares itself an example / fixture |

`#`, `//`, `/*`, `*` comment lines and `crlfcheck:ignore` lines are skipped
by line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.
`pass` is false when any high finding exists.

## Example

```sh
$ node bin/crlfcheck.js check examples/sloppy.js
crlfcheck crlfcheck/report/v1 lines=6
score=68 high=2 medium=2 low=1 pass=false
```

## Tests

```sh
npm test
```

17 tests cover each rule's firing and non-firing case, comment exemptions,
multi-finding aggregation, scoring, formatting, and rule listing.

## Limits

- Reads text with line-scoped regexes — nothing runs, no response object is
  touched, no HTTP library is loaded.
- Cannot follow values across helper functions; an allowlist helper that
  sanitizes input elsewhere looks the same as an unsanitized variable.
- Node's own HTTP layer rejects raw CR/LF in header values, but proxies,
  older runtimes, and other languages often do not — the shape is still
  worth flagging at review time.
- A clean report means "no obvious CRLF shape", not "responses cannot be
  split".

## License

MIT
