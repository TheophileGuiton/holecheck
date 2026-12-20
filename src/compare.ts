import { loadProject } from './files.ts'
import { scanProject, type ScanOptions } from './scan.ts'
import type { Finding, Report } from './types.ts'
import { findCommit, oldVersion } from './versions.ts'

export interface Comparison {
  report: Report
  /** Ids of findings that the earlier version didn't have. */
  fresh: Set<string>
  /** Files that could be read before this change, or didn't exist, and can't be read now. */
  unreadable: string[]
  /** The earlier version's history file, if it had one. */
  oldHistory: string | null
}

export const HISTORY = '.holecheck/history.json'

/** Scans an earlier commit and the folder as it is now. */
export async function scanSince(root: string, since: string, options: ScanOptions): Promise<Comparison> {
  const commit = await findCommit(root, since)
  if (!commit) throw new Error(`not a commit in this repository: ${since}`)
  const now = await loadProject(root)
  const old = await oldVersion(root, commit)
  try {
    const report = await scanProject(now, options)
    const before = await scanProject(old.loaded, options)
    // Without a full picture of the past, "new" would be a guess. A past without any code is a full picture.
    if (before.incomplete && old.loaded.project.files.length) {
      report.incomplete = true
      report.skipped.push({ what: 'the earlier version', reason: 'part of its scan failed, so new and old problems may be mixed up' })
    }
    const paths = (p: typeof now) => new Set(p.project.files.map((f) => f.path))
    return {
      report,
      fresh: whatIsNew(before.findings, report.findings, paths(old.loaded), paths(now)),
      unreadable: unreadable(report).filter((file) => !unreadable(before).includes(file)),
      oldHistory: old.loaded.project.files.find((f) => f.path === HISTORY)?.text ?? null,
    }
  } finally {
    await old.done()
  }
}

const unreadable = (r: Report) => r.skipped.filter((s) => /could not be (?:parsed|read)|minified or generated|larger than/.test(s.reason)).map((s) => s.what)

/** Layout and quotes don't change what code does. */
const plain = (text: string) => text.replace(/\s+/g, '').replace(/["'`]/g, "'").replace(/,(?=[)\]}])/g, '').replace(/;/g, '')
const isSerious = (f: Finding) => f.severity === 'critical' || f.severity === 'high'

export function whatIsNew(before: Finding[], now: Finding[], oldFiles: Set<string>, newFiles: Set<string>): Set<string> {
  const left = new Set(before)
  const fresh = new Set(now)
  const pair = (same: (a: Finding, b: Finding) => boolean) => {
    for (const b of fresh) {
      // Something harmless that has become serious deserves a new look.
      const a = [...left].find((x) => x.rule === b.rule && (isSerious(x) || !isSerious(b)) && same(x, b))
      if (!a) continue
      left.delete(a)
      fresh.delete(b)
    }
  }
  pair((a, b) => a.file === b.file && plain(a.evidence) === plain(b.evidence))
  pair((a, b) => !newFiles.has(a.file) && !oldFiles.has(b.file) && plain(a.evidence) === plain(b.evidence))
  pair((a, b) => a.file === b.file && canDiffer(b) && alike(plain(a.evidence), plain(b.evidence)) >= 0.8)
  return new Set([...fresh].map((f) => f.id))
}

/** Another key or another address is another problem, however similar the text looks. */
const canDiffer = (f: Finding) => f.rule === 'env-file-tracked' || (f.category !== 'secrets' && f.category !== 'packages' && !/has no visible|no visible limit/.test(f.evidence))

/** From 0 to 1: how many pairs of neighbouring letters two texts share. */
function alike(a: string, b: string): number {
  const pairs = (s: string) => Array.from({ length: Math.max(0, s.length - 1) }, (_, i) => s.slice(i, i + 2))
  const rest = pairs(a)
  const total = rest.length + Math.max(0, b.length - 1)
  let shared = 0
  for (const p of pairs(b)) {
    const i = rest.indexOf(p)
    if (i < 0) continue
    rest.splice(i, 1)
    shared++
  }
  return total ? (2 * shared) / total : 1
}
