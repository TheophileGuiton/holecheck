import { createHash } from 'node:crypto'
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import type { Rule } from './cwe.ts'
import { PLAIN } from './plain.ts'
import type { Finding, Report, Severity } from './types.ts'

export type Status = 'open' | 'came back' | 'fixed' | 'removed' | 'accepted'
/** No code in here: this file is shared, and may be public. */
export interface Problem { id: string; rule: Rule; severity: Severity; file: string; status: Status; firstSeen: string; changed: string; reason?: string }
/** Found by the agent, not the scanner. Never shared, because strangers couldn't easily find these themselves. */
export interface PrivateProblem { id: string; severity: Severity; file: string; line: number; problem: string; status: 'open' | 'fixed'; firstSeen: string; changed: string }

const FOLDER = '.holecheck'
const today = () => process.env.HOLECHECK_TODAY ?? new Date().toISOString().slice(0, 10)
const isOpen = (p: { status: string }) => p.status === 'open' || p.status === 'came back'

export const readText = (root: string, name: string): Promise<string | null> =>
  readFile(join(root, FOLDER, name), 'utf8').catch((e: NodeJS.ErrnoException) => {
    if (e.code === 'ENOENT') return null
    throw e
  })

function parse<T>(text: string | null, name: string): T[] {
  if (text === null) return []
  try {
    const { problems } = JSON.parse(text) as { problems: T[] }
    if (Array.isArray(problems) && problems.every((p) => p && typeof (p as { id?: unknown }).id === 'string')) return problems
  } catch { /* said below */ }
  throw new Error(`${FOLDER}/${name} can't be read. Repair it, or delete it to start a new history`)
}

/** Writes beside the file first, so a crash never leaves half of it. */
async function write(root: string, name: string, problems: { id: string }[]): Promise<void> {
  const path = join(root, FOLDER, name)
  await mkdir(join(root, FOLDER), { recursive: true })
  await writeFile(join(root, FOLDER, '.gitignore'), 'private.json\n*.new\n')
  await writeFile(`${path}.new`, `${JSON.stringify({ version: 1, problems }, null, 1)}\n`)
  await rename(`${path}.new`, path)
}

/** Accepted ids with their reasons. A damaged file accepts nothing. */
export function accepted(text: string | null): Map<string, string> {
  try {
    return new Map(parse<Problem>(text, 'history.json').filter((p) => p.status === 'accepted' && p.reason).map((p) => [p.id, String(p.reason)]))
  } catch {
    return new Map()
  }
}

/** Brings the history up to date with a fresh scan. `read` holds every file the scan really read. */
export function update(old: Problem[], report: Report, read: Set<string>, day: string): Problem[] {
  const found = new Map(report.findings.map((f) => [f.id, f]))
  const out: Problem[] = []
  const gone: Problem[] = []
  for (const p of old) {
    const f = found.get(p.id)
    if (!f) {
      gone.push(p)
      continue
    }
    found.delete(p.id)
    const back = p.status === 'fixed' || p.status === 'removed'
    out.push({ ...p, severity: f.severity, ...(back ? { status: 'came back' as const, changed: day } : {}) })
  }
  const take = (same: (f: Finding) => boolean) => {
    const f = [...found.values()].find(same)
    if (f) found.delete(f.id)
    return f
  }
  for (const p of gone) {
    // The line was edited or the file renamed, and the same kind of problem is still there. Nothing proves it was fixed.
    const f = isOpen(p) ? take((x) => x.rule === p.rule && (x.file === p.file || (!read.has(p.file) && !old.some((o) => o.file === x.file)))) : undefined
    if (f) out.push({ ...p, id: f.id, file: f.file, severity: f.severity })
    else if (!isOpen(p) && p.status !== 'accepted') out.push(p)
    else if (!wasChecked(p, report)) out.push(p)
    else if (!read.has(p.file)) out.push({ ...p, status: 'removed', changed: day })
    else out.push({ ...p, status: 'fixed', changed: day })
  }
  for (const f of found.values()) out.push({ id: f.id, rule: f.rule, severity: f.severity, file: f.file, status: 'open', firstSeen: day, changed: day })
  return out.sort((a, b) => (a.file + a.rule + a.id < b.file + b.rule + b.id ? -1 : 1))
}

/** Silence about a file proves nothing when the file or the whole check was skipped. */
const wasChecked = (p: Problem, report: Report) =>
  !report.incomplete && report.checked.includes(CATEGORY(p.rule)) && !report.skipped.some((s) => s.what === p.file)

const CATEGORY = (rule: Rule) => {
  if (/^(?:secret-in-code|secret-in-public-env|env-file-tracked|service-role-in-client|signing-key-in-code)$/.test(rule)) return 'secrets'
  if (/^(?:table-without-rls|policy-always-true|route-without-auth|action-without-auth|unverified-token)$/.test(rule)) return 'access'
  if (rule === 'vulnerable-package') return 'packages'
  return /^(?:cookie|token-never|weak-|predictable|login-|error-|secret-in-log|sent-|open-cors|encryption-|forgery-|protective-)/.test(rule) ? 'settings' : 'input'
}

export async function save(root: string, report: Report, read: Set<string>): Promise<Problem[]> {
  const next = update(parse<Problem>(await readText(root, 'history.json'), 'history.json'), report, read, today())
  await write(root, 'history.json', next)
  return next
}

export async function accept(root: string, id: string, reason: string): Promise<Problem[]> {
  const problems = parse<Problem>(await readText(root, 'history.json'), 'history.json')
  const p = problems.find((x) => x.id === id)
  if (!p) throw new Error(`no problem with id ${id}`)
  Object.assign(p, { status: 'accepted', reason: reason.trim().slice(0, 300), changed: today() })
  await write(root, 'history.json', problems)
  return problems
}

/** Adds what the agent confirmed. The same problem at the same place is kept once. */
export async function addPrivate(root: string, text: string): Promise<void> {
  const list = JSON.parse(text) as { file?: unknown; line?: unknown; severity?: unknown; plainProblem?: unknown }[]
  if (!Array.isArray(list) || !list.every((x) => typeof x?.file === 'string' && typeof x.plainProblem === 'string' && /^(?:critical|high|medium|low)$/.test(String(x.severity)))) {
    throw new Error('--found needs a list of problems with file, line, severity and plainProblem')
  }
  const problems = parse<PrivateProblem>(await readText(root, 'private.json'), 'private.json')
  for (const x of list) {
    const id = `own-${createHash('sha256').update(`${x.file}|${x.plainProblem}`).digest('hex').slice(0, 10)}`
    const known = problems.find((p) => p.id === id)
    if (known) Object.assign(known, { line: Number(x.line) || 1, ...(known.status === 'fixed' ? { status: 'open', changed: today() } : {}) })
    else problems.push({ id, severity: x.severity as Severity, file: String(x.file), line: Number(x.line) || 1, problem: String(x.plainProblem), status: 'open', firstSeen: today(), changed: today() })
  }
  await write(root, 'private.json', problems)
}

export async function markFixed(root: string, id: string): Promise<void> {
  const problems = parse<PrivateProblem>(await readText(root, 'private.json'), 'private.json')
  const p = problems.find((x) => x.id === id)
  if (!p) throw new Error(`no problem with id ${id} among those the agent found. The scanner's own problems are marked as fixed by --save`)
  Object.assign(p, { status: 'fixed', changed: today() })
  await write(root, 'private.json', problems)
}

const ORDER: Severity[] = ['critical', 'high', 'medium', 'low']
const cell = (s: string) => s.replace(/[\r\n]+/g, ' ').replace(/\|/g, '\\|').replace(/</g, '&lt;')

/** One readable page, from a fresh scan and the two history files. */
export async function report(root: string, scan: Report, problems: Problem[], name: string): Promise<string> {
  const own = parse<PrivateProblem>(await readText(root, 'private.json'), 'private.json')
  const line = new Map(scan.findings.map((f) => [f.id, f.line]))
  const open = [
    ...problems.filter(isOpen).map((p) => ({ ...p, what: PLAIN[p.rule], at: `${p.file}${line.has(p.id) ? `:${line.get(p.id)}` : ''}`, by: 'scanner, not yet confirmed' })),
    ...own.filter(isOpen).map((p) => ({ ...p, what: p.problem, at: `${p.file}:${p.line}`, by: 'confirmed by reading the code' })),
  ].sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity))
  const fixed = [
    ...problems.filter((p) => p.status === 'fixed' || p.status === 'removed').map((p) => ({ ...p, what: PLAIN[p.rule] })),
    ...own.filter((p) => p.status === 'fixed').map((p) => ({ ...p, what: p.problem })),
  ].sort((a, b) => (a.changed < b.changed ? 1 : -1))
  const ok = problems.filter((p) => p.status === 'accepted')
  const part = (title: string, head: string, rows: string[], none: string) => [`## ${title} (${rows.length})`, '', ...(rows.length ? [head, head.replace(/[^|]+/g, '---'), ...rows] : [none]), '']
  return [
    `# Security report: ${cell(name)}`, '', `Made with HoleCheck on ${today()}.`, '',
    'This report lists what was found by reading the code. It is not a promise that nothing else is wrong.', '',
    ...(scan.incomplete ? ['**Part of the check failed, so this report is incomplete.**', ''] : []),
    ...part('Open', '| Severity | Problem | Where | Since | How sure |', open.map((p) => `| ${p.severity} | ${cell(p.what)}${p.status === 'came back' ? ' (came back)' : ''} | ${cell(p.at)} | ${p.firstSeen} | ${p.by} |`), 'Nothing open in what was checked.'),
    ...part('Fixed', '| Problem | Where | Found | Closed | How |', fixed.map((p) => `| ${cell(p.what)} | ${cell(p.file)} | ${p.firstSeen} | ${p.changed} | ${p.status === 'removed' ? 'code removed' : 'fixed'} |`), 'Nothing yet.'),
    ...part('Accepted', '| Problem | Where | Reason | Date |', ok.map((p) => `| ${cell(PLAIN[p.rule])} | ${cell(p.file)} | ${cell(p.reason ?? '')} | ${p.changed} |`), 'Nothing.'),
    '## What was checked', '', `${scan.filesRead} files, for: ${scan.checked.join(', ') || 'nothing'}.`, '',
    'Not checked: the live server, hosting settings and database dashboard.',
    ...scan.skipped.map((s) => `- ${cell(s.what)}: ${cell(s.reason)}`), '',
  ].join('\n')
}
