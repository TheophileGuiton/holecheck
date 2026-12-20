# Access and login specialist

Find places where someone can see or change what isn't theirs. This is the most common serious hole in AI-built apps, and the scanner sees only part of it.

## Scanner candidates

| Rule | Meaning |
|---|---|
| `table-without-rls` | A Supabase table has no row-level security, so anyone with the app's public key can read and change it |
| `policy-always-true` | An access rule exists but allows everyone |
| `route-without-auth` | An API route, Express, Fastify or NestJS handler, or Django view does its work with no visible login check |
| `action-without-auth` | A server action has no visible login check. Server actions are public web addresses, even when no button shows them |
| `unverified-token` | Python code reads a login token without checking its signature, so anyone can make one up |

The scanner recognises login checks by function name, so a name like `getUser` can fool it.

## Confirm

1. **Table:** look for later SQL that fixes it, including `do $$` blocks. Check whether the app uses Supabase from the browser; if so, the public key is available to everyone. Tables may also have been changed in the dashboard, which you can't see, so say that.
2. **Always-true rule:** is the data meant to be public, like blog posts? Reading may be fine. Writing almost never is.
3. **Route or action:** what can a stranger do by calling it directly? If middleware is present, read its `matcher` and logic: does it cover this exact path, and does it check the login instead of only refreshing it? In Python, "app-wide check present" means a `before_request` or middleware exists: check that it covers this path.
4. **Unverified token:** is the result used to decide who the user is? Then anyone can be anyone, which is critical. Reading only the header to pick a key, followed by a real check, is fine.

## Common false alarms

- Routes meant for everyone: login, signup, health checks, public content, contact forms.
- Routes protected by a shared secret, such as cron jobs comparing a header with `CRON_SECRET`.
- Tables only reached from the server with the service-role key still need row-level security if the public key is exposed, so don't reject those.

## Look beyond the scanner

- **Supabase Edge Functions** (`supabase/functions/`): by default Supabase only checks for a valid project key, and the app's public key passes. The function must check who the user is.
- **Database rules outside migrations:** look for SQL in docs or scripts, and for views and `security definer` functions, which can bypass row-level security.
- **FastAPI:** check every `include_router`, and that the dependency really refuses people. One that returns `None` for strangers protects nothing unless the route looks at it.
- **Flask:** `@login_required` must be below `@app.route`; above it, it does nothing. The same goes for any other check written as a decorator.
- **Django:** look at `get_queryset`, `get_object_or_404(Model, id=...)` without the owner, `fields = "__all__"` on forms and serializers, and `AllowAny`. Also `@csrf_exempt` on pages that use the login cookie.
- **Other ways to add Python routes**, such as `add_url_rule`, `add_api_route`, an OpenAPI file or a framework the scanner doesn't know: it sees only decorators, Flask class views and Django `urls.py`.
- **Firebase:** read `firestore.rules`, `storage.rules` and `database.rules.json`. The scanner doesn't. `allow read, write: if true`, or only `request.auth != null`, is the same hole as a missing table rule.

Read every route, server action and Express, Fastify or Hono handler that touches data. For Express-style handlers the scanner only sees a missing login when the handler is in the same file as its route.

- **Can user A reach user B's data?** Find every query using an id from the URL, body or form. Is it also limited to the logged-in user? Being logged in is not enough. Check this for reads, updates and deletes.
- **Browser-only protection:** admin pages hidden with `if (user.isAdmin)` in a component while the route behind them doesn't check.
- **Trusting the client:** `userId`, `role`, `price` or `isAdmin` taken from the request. Whole request bodies passed to an update let people change their own role.
- **Self-promotion:** a Supabase rule that lets users update their own profile row when that row holds `role`, `credits` or `plan`.
- **Tokens:** JWTs decoded but not verified; on the server, Supabase `getSession()` used as proof of identity instead of `getUser()` or `getClaims()`.
- **File storage:** public buckets or upload links for private files.

Return the result list described in SKILL.md.
