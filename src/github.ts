import { appendFile, readFile } from 'node:fs/promises'
import type { Comparison } from './compare.ts'
import { accepted } from './history.ts'
import { PLAIN } from './plain.ts'
import { isSerious, isSure } from './sure.ts'
import type { Finding, Report } from './types.ts'
import { findCommit, git } from './versions.ts'

/** GitHub shows at most ten notes of each kind per step. The summary has them all. */
const MAX_NOTES = 10
const MAX_ROWS = 100

/** Which commit this change should be compared with, or why there is none. */
export async function comesAfter(root: string): Promise<{ commit: string } | { why: string }> {
  const file = process.env.GITHUB_EVENT_PATH
  const event = file ? (JSON.parse(await readFile(file, 'utf8')) as Event) : {}
  const name = event.pull_request?.base?.sha ?? event.before
  if (!name) return { why: 'this run was not started by a change' }
  let commit = /^0+$/.test(name) ? null : await findCommit(root, name)
  if (!commit && /^0+$/.test(name) && event.repository?.default_branch) commit = await findCommit(root, `origin/${event.repository.default_branch}`)
  if (!commit) return { why: /^0+$/.test(name) ? 'this is the first push of this branch' : 'the earlier version is missing here. Set "fetch-depth: 0" for actions/checkout' }
  // Compare with the point where the branch split off, so that other people's work isn't blamed on this change.
  const shared = event.pull_request || /^0+$/.test(name) ? await git(root, 'merge-base', commit, 'HEAD').then((s) => s.trim(), () => '') : commit
  const head = await findCommit(root, 'HEAD')
  return shared && shared !== head ? { commit: shared } : { why: shared ? 'there is nothing to compare this version with' : 'no shared history was found. Set "fetch-depth: 0" for actions/checkout' }
}
interface Event { before?: string; pull_request?: { base?: { sha?: string } }; repository?: { default_branch?: string } }

/** Project text can hold anything, including text that looks like a GitHub command. */
const inNote = (s: string) => s.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')
const inField = (s: string) => inNote(s).replace(/:/g, '%3A').replace(/,/g, '%2C')
const inTable = (s: string) => s.replace(/[\r\n]+/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/[\\`*_[\]|~#@]/g, (c) => `&#${c.charCodeAt(0)};`)

export interface Outcome { code: 0 | 1 | 2; notes: string; summary: string }

export function judge(report: Report, change: Comparison | { why: string }, newHistory: string | null, neverFail: boolean): Outcome {
  const compared = 'fresh' in change
  const before = accepted(compared ? change.oldHistory : null)
  const now = accepted(newHistory)
  const isNew = (f: Finding) => compared && change.fresh.has(f.id) && !before.has(f.id)
  const stops = report.findings.filter((f) => isNew(f) && isSerious(f) && isSure(f))
  const look = report.findings.filter((f) => isNew(f) && !stops.includes(f))
  const code = report.incomplete ? 2 : stops.length ? 1 : 0

  const note = (kind: string, f: Finding) => `::${kind} file=${inField(f.file)},line=${f.line},title=${inField(`HoleCheck: ${PLAIN[f.rule]}`)}::${inNote(`${PLAIN[f.rule]}. ${f.severity}, ${f.cwe}`)}\n`
  const kind = neverFail ? 'warning' : 'error'
  let notes = [...stops.slice(0, MAX_NOTES).map((f) => note(kind, f)), ...look.filter(isSerious).slice(0, MAX_NOTES).map((f) => note('notice', f))].join('')
  const unreadable = compared ? change.unreadable : []
  notes += unreadable.slice(0, MAX_NOTES).map((file) => `::warning file=${inField(file)},title=HoleCheck::This file couldn't be read, so it was not checked\n`).join('')
  if (report.incomplete) notes += `::${kind} title=HoleCheck::HoleCheck could not finish. See the summary.\n`
  if (!compared) notes += `::warning title=HoleCheck::Nothing to compare with: ${inNote(change.why)}\n`

  const table = (list: Finding[]) => [
    '| What could happen | Where | Severity |', '|---|---|---|',
    ...list.slice(0, MAX_ROWS).map((f) => `| ${inTable(PLAIN[f.rule])} | ${inTable(f.file)}:${f.line} | ${f.severity} |`),
    ...(list.length > MAX_ROWS ? [`| and ${list.length - MAX_ROWS} more | | |`] : []), '',
  ]
  const s = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`
  const out = ['## HoleCheck', '']
  if (report.incomplete) out.push('**Couldn\'t finish.** Part of the check failed, so this is not a clean result.', '')
  if (stops.length) out.push(`**${s(stops.length, 'new serious problem')}** in this change:`, '', ...table(stops))
  else if (compared && !report.incomplete) out.push('**No new serious problems in what this check can see.**', '')
  if (unreadable.length) {
    const names = unreadable.slice(0, MAX_NOTES).map(inTable).join(', ')
    out.push(`**Not checked:** ${s(unreadable.length, 'file')} in this change couldn't be read: ${names}${unreadable.length > MAX_NOTES ? ' and more' : ''}.`, '')
  }
  if (look.length) out.push(`${s(look.length, 'other new thing')} worth a look. These can be false alarms:`, '', ...table(look))
  if (!compared) out.push(`Nothing to compare with: ${inTable(change.why)}. Here is everything found, and nothing was blocked.`, '', ...(report.findings.length ? table(report.findings) : ['Nothing was found.', '']))
  else {
    const old = report.findings.length - stops.length - look.length
    if (old) out.push(`${s(old, 'finding')} already there before this change, or accepted earlier.`, '')
  }
  const added = [...now].filter(([id]) => !before.has(id))
  if (compared && added.length) {
    out.push('This change also marks problems as accepted. That counts only after it is merged, so read the reasons:', '', ...added.map(([id, why]) => `- ${inTable(id)}: ${inTable(why)}`), '')
  }
  out.push(`Checked: ${report.checked.join(', ') || 'nothing'}.`)
  if (report.skipped.length) out.push('', '<details><summary>Not checked</summary>', '', ...report.skipped.slice(0, MAX_ROWS).map((x) => `- ${inTable(x.what)}: ${inTable(x.reason)}`), '', '</details>')
  out.push('', 'This reads code only and can miss things. For a deeper look, ask your AI tool: "do a full security audit".', '')
  return { code: neverFail ? 0 : code, notes, summary: out.join('\n') }
}

export async function tell(outcome: Outcome): Promise<void> {
  process.stdout.write(outcome.notes)
  if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, outcome.summary)
  else process.stdout.write(outcome.summary)
}
