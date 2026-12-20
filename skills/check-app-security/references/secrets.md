# Secrets specialist

Find passwords and keys that strangers can get hold of. The usual routes are the browser, the git history and a shared repo.

## Scanner candidates

| Rule | Meaning |
|---|---|
| `secret-in-code` | A value shaped like a real key or database password is written in a file, or code gives a password a fixed value. Google `AIza` keys need a closer look: Firebase web keys are public, Gemini keys are not |
| `signing-key-in-code` | The key that signs logins or links, or that encrypts data, is written in the code, often as a fallback |
| `secret-in-public-env` | A secret uses a `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_` or `EXPO_PUBLIC_` name, which copies it into browser code |
| `env-file-tracked` | An `.env` file with values is saved in git |
| `service-role-in-client` | Supabase's service-role key, which bypasses every access rule, is used in browser code |

## Confirm

1. Open the file. Is it a real value, or a sample in docs or a test?
2. Work out who can see it. Browser code: everyone. A tracked file: everyone with repo access, and everyone if the repo is public. You usually can't tell whether it is public, so say so.
3. For a public env name, check that the value really is secret. A name in code with no value anywhere is still a hole if the owner sets it on their host.
4. For a service-role key in browser code, check whether the value really gets there. Next.js and Vite leave out variables without a public prefix, so the code just breaks. It does leak if the config copies it (`env` in `next.config`, `define` in `vite.config`), if it is passed as a prop, or if it is written out. If it doesn't leak today, report it as low and warn against "fixing" it with a public prefix.

A live key or password saved in git is **confirmed** and at least **high**, even if no code uses it and it never reaches the browser. Anyone who ever gets a copy of the repo can use it.

Use `git log --oneline -- <file>` to see whether a secret file was committed before. Deleting a file doesn't remove it from history.

**Signing keys:** Django's `SECRET_KEY`, Flask's `secret_key`, JWT and session secrets prove who is logged in. Whoever knows one can often log in as anyone. A fallback such as `os.getenv("SECRET_KEY", "dev")` or `process.env.JWT_SECRET || 'dev'` is just as bad if the live server might not set the variable, because the app then runs on the known key without any warning. If something stops the app from starting with the fallback, it is a false alarm.

## Common false alarms

- Keys meant to be public: Supabase anon or publishable keys, Stripe `pk_` keys, Firebase web config, analytics ids. They are only a problem if access rules are missing, which is the access specialist's job.
- Test-only fake values and documentation samples.
- An env file holding only harmless settings.

## Look beyond the scanner

- Passwords, database URLs with passwords written in settings files, page templates and start-up scripts.
- AI provider clients created in the browser, such as `dangerouslyAllowBrowser: true`.
- API routes or server components that send a secret, or a whole user record with a password hash, to the browser.
- Accounts created with a password everyone can read, such as a seeded admin or a default for imported users.
- `.env` missing from `.gitignore`.
- Python: API responses that return a whole database object, including a password hash (FastAPI without a `response_model`, Django `fields = "__all__"`).

When quoting a secret, show only its short form. Never test whether a key works.

Return the result list described in SKILL.md. For every real leaked key, `suggestedFix` must include replacing the key at its provider.
