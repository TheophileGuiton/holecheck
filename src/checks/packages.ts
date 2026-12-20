import { basename, dirname } from 'node:path/posix'
import { makeFinding } from '../finding.ts'
import { isLockfile, isPythonLock, isRequirements, readLockfile, unpinned, UnsupportedLockfile, type Dep } from '../lockfiles.ts'
import { depKey, queryOsv } from '../osv.ts'
import type { Check, Skipped } from '../types.ts'

export function makePackagesCheck(fetchFn?: typeof fetch): Check {
  return async (project, { offline }) => {
    const notChecked = (reason: string) => ({ what: 'packages', reason })
    if (offline) return { findings: [], skipped: [notChecked('offline mode: known vulnerabilities were not looked up')] }

    const lockfiles = project.files.filter((f) => isLockfile(f.path))
    if (!lockfiles.length) {
      return { findings: [], skipped: [notChecked('no lockfile found, so exact package versions are unknown')] }
    }

    const skipped: Skipped[] = []
    const deps: Dep[] = []
    let readable = 0
    for (const file of lockfiles) {
      try {
        deps.push(...readLockfile(file))
        readable++
      } catch (e) {
        // Parser errors can quote the file, so only our own messages are passed on.
        const why = e instanceof UnsupportedLockfile ? `: ${e.message}` : ''
        skipped.push({ what: file.path, reason: `could not read this lockfile${why}` })
      }
    }
    if (!readable) return { findings: [], skipped: [...skipped, notChecked('no readable lockfile')] }

    for (const file of lockfiles) {
      const loose = isRequirements(file.path) ? unpinned(file) : []
      if (!loose.length) continue
      const more = loose.length > 5 ? ` and ${loose.length - 5} more` : ''
      skipped.push({ what: file.path, reason: `${loose.length} package(s) without an exact version: ${loose.slice(0, 5).join(', ')}${more}` })
    }

    const dirs = (python: boolean) => lockfiles.filter((f) => isPythonLock(f.path) === python).map((f) => dirname(f.path))
    const locked = { js: dirs(false), python: dirs(true) }
    for (const { path, text } of project.files) {
      const isPackageJson = basename(path) === 'package.json' && /"dependencies"\s*:/.test(text)
      const isPyproject = basename(path) === 'pyproject.toml' && /^\s*dependencies\s*=|^\[tool\.poetry\.dependencies\]/m.test(text)
      if (!isPackageJson && !isPyproject) continue
      const covered = isPyproject ? locked.python : locked.js
      const dir = dirname(path)
      if (!covered.some((c) => c === '.' || c === dir || dir.startsWith(`${c}/`))) {
        skipped.push({ what: path, reason: 'no lockfile, so its exact package versions are unknown' })
      }
    }

    let vulns
    try {
      vulns = await queryOsv(deps, fetchFn)
    } catch (e) {
      return { findings: [], incomplete: true, skipped: [...skipped, notChecked(`could not reach the vulnerability database: ${(e as Error).message}`)] }
    }

    const findings = deps.flatMap((d) =>
      (vulns.get(depKey(d)) ?? []).map((v) => makeFinding({
        rule: 'vulnerable-package', category: 'packages', severity: v.severity, file: d.file, line: d.line,
        evidence: `${d.name} ${d.version}: ${v.summary} (${v.id}), ${v.fixed ? `fixed in ${v.fixed}` : 'no fixed version yet'}`,
        needsReview: true,
      })))
    return { findings, skipped }
  }
}
