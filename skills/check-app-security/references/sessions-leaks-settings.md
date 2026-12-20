# Sessions, leaks and settings specialist

Find logins that are easy to steal or guess, information that escapes, and protections that are switched off.

## Scanner candidates

| Rule | Meaning |
|---|---|
| `login-without-limit` | Login, password reset or code checking can be tried without end |
| `weak-password-hash` | Passwords are stored with a fast hash, or too few rounds, so a stolen database is quickly cracked |
| `weak-hash` | MD5 or SHA-1 is used. Harmless for checksums, not for anything that proves identity |
| `predictable-token` | A code, password or token is made with ordinary random numbers, which can be guessed |
| `token-never-expires` | A login token works forever, or its end date is ignored |
| `cookie-without-secure` | A cookie can travel over an unencrypted connection |
| `cookie-readable-by-scripts` | A cookie can be read by scripts on the page, so one page injection steals it |
| `error-details-shown` | Visitors see internal error text. The evidence may cover more places in the same file |
| `secret-in-log` | Passwords, tokens or whole requests are written to logs |
| `sent-without-encryption` | A key or password is sent to a plain `http://` address |
| `open-cors` | Any other site can read answers meant for the logged-in visitor |
| `forgery-check-off` | Another site can submit this form as the logged-in visitor |
| `protective-header-off` | A browser protection, such as the one against being framed, is switched off |
| `encryption-check-off` | The server accepts any certificate, so someone in between can read the traffic |

## Confirm

1. **Limits:** look for one in middleware, a proxy config or the hosting setup. A limit only on login leaves reset and code checking open. A six-digit code without a limit is guessed quickly: high.
2. **Cookies:** what does this one do? A login or access cookie matters; a colour theme doesn't. Frameworks can set defaults elsewhere.
3. **Errors:** what could the text hold? Database messages and stack traces show table names, paths and sometimes values. Messages the app wrote for visitors are fine. Look for a request value that switches details on, such as `?debug=1`.
4. **Open access from other sites:** it is serious only when the browser also sends the login. Cookies, yes. A token the page adds itself, usually no.
5. **Forms from other sites:** it matters only for pages that change something and use a login cookie. APIs that need a token in a header are safe.

## Common false alarms

- Seed scripts, tests and local tools that can't run on the live server.
- `Math.random()` for colours, shuffling or display ids.
- Hashes used for caching, file names or comparing files.

## Look beyond the scanner

- **Logging out and changing a password:** does the old session really stop on the server, or is only the cookie removed? Do other sessions end after a password change or reset, or when an account is disabled?
- **Before and after login:** is a fresh session made at login, or is one kept that a visitor could have chosen?
- **Codes and links:** can a reset link, invite or one-time code be used twice, by another account, or after it should have ended? Is it stored readable in the database? Is it sent back in the response?
- **Which accounts exist:** different messages, status codes or clear timing differences for "no such account" and "wrong password" at login, signup and reset.
- **What answers contain:** password hashes, internal notes, other people's contact details, or keys in a JSON answer, even if the page doesn't show them.
- **Encryption:** fixed or reused starting values, ECB mode, encryption without an integrity check, comparing signatures with `==`.
- **A record of important actions:** role changes, refunds, deletions and failed logins that leave no trace.

Return the result list described in SKILL.md.
