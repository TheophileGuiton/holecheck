# Full audit

Use this when someone asks for a full, deep or complete audit, or wants every problem listed. The launch check looks for what would hurt most; this goes through the whole app.

The rules in SKILL.md still apply.

## 1. List every way in

Run the scanner as in SKILL.md, with `--text`, and read all of its output. Its "Ways in" list is your checklist. Then add every place it doesn't know that accepts something from outside:

- pages with server code, API routes, server actions, GraphQL fields, sockets, webhooks
- background jobs, scheduled tasks, queue readers, uploads and imports
- settings, seed and start-up files that shape the live app
- browser code that handles logins, or puts data on the page

Search for how this framework declares routes, so that you don't miss files. Read each listed file completely, including helpers it calls.

## 2. Ask the same questions at every way in

Don't stop at the first problem in a function: one function often has several.

1. **Who can call it?** Is a login needed, and the right role? Is the check on this exact path and method?
2. **Whose record is it?** For each id that comes in: does the code prove that this person may use this record, for reading, changing and deleting? Check every id, including ids of people, teams and parents being linked.
3. **Which fields can they set?** Role, owner, price, status, credit, approval.
4. **Do the values make sense?** Negative, zero or huge amounts, dates in the past, skipped steps, the same request twice or at the same moment, approving your own request.
5. **Where does the text go?** Follow it into queries, commands, pages, templates, file names, addresses, headers, redirects, logs, spreadsheets and AI prompts.
6. **What comes back?** Too many fields, another person's data, error details, or an answer that shows whether an account or record exists.
7. **How often and how big?** Login, signup, asking for a reset, using a reset link, codes, making accounts, email, paid services, uploads, and lists or loops whose size the visitor chooses. Judge each one by itself: a limit on login says nothing about the others.
8. **What is left behind?** Secrets stored readable, secrets in logs, and important actions without a record.

Then read the five briefs in `references/` completely and go through what each one adds. In a large app, take one folder at a time.

## 3. Go round a second time

The first round finds what stands out. What it misses is usually something that *isn't there*. Before you write anything down, go through the checklist again, one way in at a time, with the code in front of you. For each one, name:

- the line that checks the login and the role,
- the line that ties every incoming id to this person, including keys and integrations that aren't people,
- what limits the number of tries, where that matters,
- each field that is sent back, and whether this caller should see it.

Where you can't name the line, you have a finding, unless nothing is gained by it. Read the file again if you don't remember it. Do the same for stored secrets: which columns hold a password, token or signing key that can be read as it is?

## 4. Decide

- Give every scanner candidate an answer: confirmed, possible or rejected. Each one points at a line worth reading, and there is often a second problem next to it.
- Test every finding against the code: is there a check in middleware, a parent router, a database rule or a helper that stops it? If so, drop it.
- Drop anything where you can't say what somebody gains. "Could be stricter" is not a finding.
- The same mistake in several functions is several places to fix. List each place with the line that has to change, not the file's first line.
- One mistake at one place is one finding. Don't list it again under another name, or again where its effect shows up.
- Use the most exact weakness number (CWE). The scanner's number is right for its own candidates: a key that signs logins is CWE-321, not the broader CWE-798.

## 5. Report

Start with the verdict from SKILL.md, then a table: number, severity, what could happen, file and line. Below it, for each finding: what is wrong, how it would be abused, and how to fix it. Put the public weakness number (CWE) in the details, since companies ask for it.

Name the numbers: how many ways in you found, how many you read, and what you didn't read. Never say that everything is covered.

If a fixed output format was asked for, use that instead and include every confirmed finding.

Offer to save the report as a file, and to start fixing the worst one.
