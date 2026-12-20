import { isCode, parse } from './ast.ts'
import { checkAccess } from './checks/access.ts'
import { checkJsRoutes } from './checks/js-routes.ts'
import { checkJsSecrets } from './checks/js-secrets.ts'
import { checkJsSettings } from './checks/js-settings.ts'
import { checkMoreJsInput } from './checks/js-input.ts'
import { checkInput } from './checks/input.ts'
import { makePackagesCheck } from './checks/packages.ts'
import { checkPythonAccess } from './checks/python-access.ts'
import { checkPythonInput } from './checks/python-input.ts'
import { checkMorePythonInput, checkPythonSettings } from './checks/python-settings.ts'
import { checkPythonSecrets } from './checks/python-secrets.ts'
import { checkSecrets } from './checks/secrets.ts'
import { loadProject } from './files.ts'
import { isPython, parsePython } from './python/ast.ts'
import { waysIn } from './ways-in.ts'
import { CATEGORIES, type Category, type Check, type Report } from './types.ts'

/** Runs several checks as one. */
const both = (...parts: Check[]): Check => async (project, options) => {
  const results = await Promise.all(parts.map((check) => check(project, options)))
  return {
    findings: results.flatMap((r) => r.findings),
    skipped: results.flatMap((r) => r.skipped),
    incomplete: results.some((r) => r.incomplete),
  }
}

const CHECKS: Partial<Record<Category, Check>> = {
  secrets: both(checkSecrets, checkJsSecrets, checkPythonSecrets),
  access: both(checkAccess, checkJsRoutes, checkPythonAccess),
  input: both(checkInput, checkMoreJsInput, checkPythonInput, checkMorePythonInput),
  settings: both(checkJsSettings, checkPythonSettings),
  packages: makePackagesCheck(),
}

export interface ScanOptions { only?: Category[]; offline: boolean }

export async function scan(root: string, options: ScanOptions, checks: Partial<Record<Category, Check>> = CHECKS): Promise<Report> {
  return scanProject(await loadProject(root), options, checks)
}

export async function scanProject(
  { project, skipped }: Awaited<ReturnType<typeof loadProject>>,
  options: ScanOptions,
  checks: Partial<Record<Category, Check>> = CHECKS,
): Promise<Report> {
  for (const file of project.files) {
    if (isCode(file.path) && !parse(file)) skipped.push({ what: file.path, reason: 'could not be parsed' })
    if (isPython(file.path) && parsePython(file).broken) skipped.push({ what: file.path, reason: 'parts of it could not be parsed' })
  }

  const report: Report = { version: 1, filesRead: project.files.length, checked: [], skipped, incomplete: false, findings: [], waysIn: [] }
  if (!project.files.length) {
    report.incomplete = true
    report.skipped.push({ what: 'everything', reason: 'no files to check were found in this folder' })
    return report
  }
  const hasCode = project.files.some((f) => isCode(f.path) || isPython(f.path))
  const hasSql = project.files.some((f) => f.path.endsWith('.sql'))

  for (const category of CATEGORIES) {
    const check = checks[category]
    if (!check || (options.only && !options.only.includes(category))) continue
    if ((/^(?:input|settings)$/.test(category) && !hasCode) || (category === 'access' && !hasCode && !hasSql)) {
      report.skipped.push({ what: category, reason: 'no JavaScript, TypeScript or Python files found' })
      continue
    }
    try {
      const result = await check(project, options)
      report.findings.push(...result.findings)
      report.skipped.push(...result.skipped)
      if (result.incomplete) report.incomplete = true
      if (!result.skipped.some((s) => s.what === category)) report.checked.push(category)
    } catch (e) {
      report.incomplete = true
      report.skipped.push({ what: category, reason: `check failed: ${(e as Error).message}` })
    }
  }

  try {
    report.waysIn = waysIn(project)
  } catch {
    report.incomplete = true
    report.skipped.push({ what: 'the list of ways in', reason: 'too complex to work out' })
  }

  const seen = new Map<string, number>()
  for (const finding of report.findings) {
    const n = (seen.get(finding.id) ?? 0) + 1
    seen.set(finding.id, n)
    if (n > 1) finding.id += `-${n}`
  }
  return report
}
