# Unsafe input specialist

Find places where text from a stranger is run, stored or sent somewhere it shouldn't be.

## Scanner candidates

| Rule | Meaning |
|---|---|
| `sql-from-string` | A database query is glued together from text |
| `dynamic-code` | `eval`, `exec`, `new Function` or a page template built from text runs changeable text as code |
| `shell-with-variable` | A system command includes changeable text |
| `raw-html` | HTML is put on the page without cleaning |
| `request-to-user-url` | The server visits an address the visitor chose |
| `file-from-user-path` | A file is opened, saved or sent using a name the visitor chose |
| `unsafe-load` | Python's `pickle`, or YAML without the safe loader, opens data that can run code |
| `debug-mode` | Flask or Django is set to show its debug pages |
| `open-redirect` | The visitor chooses which site they are sent to next, which helps fake login pages |
| `nosql-from-visitor` | A MongoDB filter takes what the visitor sent, so `{ "$ne": null }` can match everyone |
| `mass-assignment` | Everything the visitor sent is saved, including fields the page never shows |
| `xml-external-entities` | Uploaded XML can make the server read its own files |
| `unsigned-webhook` | A webhook accepts messages without checking who sent them |

## Confirm

Trace the value backwards from the dangerous line to where it enters the app. It is confirmed only if an outsider controls it: URL, form, request body, header, uploaded file, a database field users can edit, or a third party's response.

1. **SQL:** is the changeable part a user's value, or a fixed table name from the code?
2. **Shell and code:** if outside text arrives here, the attacker runs commands on the server. Treat it as critical.
3. **Raw HTML:** who wrote the content? Text from users that is shown to other users is serious. The owner's own blog posts are not.
4. **User URL:** can it reach internal addresses, such as `localhost` or `169.254.169.254`? Is there an allowlist of hosts? Checking only that it starts with `https` isn't enough.
5. **Webhook:** what does a fake message achieve? Marking an order as paid is critical.
6. **File path:** can `../` or a name starting with `/` leave the folder? Reading can leak keys; writing can replace the app's own code. FastAPI's `file.filename` is not cleaned.
7. **Unsafe load:** who can change the data? A cookie, upload or request is critical. A file the app's owner made is not a problem.
8. **Debug mode:** does the live server run this line? Check the Dockerfile, Procfile and start command. `python app.py` runs `app.run(debug=True)`: anyone who reaches the debugger may run code. Under gunicorn or uvicorn the `__main__` block doesn't run. Django's `DEBUG = True` shows settings and code to visitors when something breaks.

9. **Redirect:** does the code compare the address with a list, or only check that it starts with `/`? `//evil.com` starts with `/` too.
10. **Saving everything:** which fields does the table have? `role`, `ownerId`, `balance` or `status` make it serious. A validator that drops unknown fields makes it safe.

## Common false alarms

- Build scripts, command-line tools and tests run only by the developer.
- Values checked against a fixed list, or converted to a number, before use.
- Markdown renderers that clean their output. Check the library's settings: many don't by default.

## Look beyond the scanner

- Query objects built from the request, such as `find(req.body)` in MongoDB, or Supabase `.or()` filters containing user text.
- Uploads: is the type decided by the visitor's own label? Can a page or script be uploaded and then opened on the app's own address? Is there a size limit?
- User-supplied links in `href` that could start with `javascript:`.
- AI features: user or web text placed in a prompt for a model that can call tools, and model output run as code, SQL or HTML.
- Paid API calls, such as AI models, email or SMS, that a stranger can trigger without limit. This costs the owner money.
- Python: values passed through helper functions before they reach a query, command or address, since the scanner follows names only inside one function or file. Also `.extra()` and `RawSQL` in Django.
- Spreadsheet exports where a cell can start with `=`, `+`, `-` or `@`.
- LDAP, XPath and search queries, email headers and other text formats glued together from input.
- Business rules: negative amounts, skipped steps, the same coupon or payment used twice, approving your own request.

Return the result list described in SKILL.md.
