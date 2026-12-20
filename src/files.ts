import { execFile } from 'node:child_process'
import { readdir, readFile, stat } from 'node:fs/promises'
import { basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { isLockfile } from './lockfiles.ts'
import type { Project, Skipped, SourceFile } from './types.ts'

const run = promisify(execFile)

const TOOL_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', '.svelte-kit', '.vercel', '.netlify', '.turbo', '.cache',
  'venv', '.venv', '__pycache__', 'site-packages', '.tox', '.nox', '.mypy_cache', '.pytest_cache', '.ruff_cache',
])
/** Only skipped beside a package.json: `app/api/build/route.ts` is real code. */
const BUILD_DIRS = new Set(['dist', 'build', 'out', 'coverage'])
const VENDOR_DIRS = new Set(['bower_components', 'third_party', 'jspm_packages'])
/** The comments a file starts with. */
const HEADER = /^\s*;?\s*(?:\/\/[^\n]*(?:\n\s*|$)|\/\*[\s\S]*?\*\/\s*)+/
/** A library's own name, version and copyright at the top of a file served to browsers. */
const isLibraryCopy = (path: string, text: string) => /(?:^|\/)(?:public|static|assets|www|wwwroot|vendor|vendors|plugins|libs?)\//.test(path) && /\.js$/.test(path)
  && /\bv?\d+\.\d+\.\d+\b|@license|licen[sc]ed? under|\/license\b|\(c\) \d{4}|copyright/i.test((HEADER.exec(text)?.[0] ?? '').slice(0, 900))
const MAX_BYTES = 1_000_000
const MAX_LINE = 5_000

const isEnv = (path: string) => /^\.env($|\.)/.test(basename(path))
const isPartlySupported = (path: string) => /\.(vue|svelte|astro)$/.test(path)
export const isReadable = (path: string) =>
  isEnv(path) || isLockfile(path) || isPartlySupported(path) || /\.([cm]?[jt]s|[jt]sx|sql|json|ya?ml|html?|pyw?|toml|ini|cfg|jinja2?|j2|ejs|hbs|handlebars|pug)$/.test(path)

/** Other common languages, so that a report never stays silent about code nobody scanned. */
const UNREAD_CODE = /\.(ipynb|rb|php|go|java|kt|rs|cs|exs?|scala|swift|dart|erb)$/

interface Walk { files: string[]; repos: string[]; skipped: Skipped[] }

/** Lists files without following links, noting nested git repos on the way. */
async function walk(root: string): Promise<Walk> {
  const out: Walk = { files: [], repos: [], skipped: [] }
  const visitDir = async (dir: string) => {
    let entries
    try {
      entries = await readdir(join(root, dir), { withFileTypes: true })
    } catch {
      out.skipped.push({ what: dir || '.', reason: 'could not be read' })
      return
    }
    if (entries.some((e) => e.name === '.git')) out.repos.push(dir)
    if (entries.some((e) => e.name === 'pyvenv.cfg')) return
    const isPackage = dir === '' || entries.some((e) => e.name === 'package.json')
    for (const entry of entries) {
      const path = dir ? `${dir}/${entry.name}` : entry.name
      if (entry.isFile()) out.files.push(path)
      if (!entry.isDirectory() || TOOL_DIRS.has(entry.name)) continue
      if (VENDOR_DIRS.has(entry.name)) out.skipped.push({ what: path, reason: 'third-party code' })
      else if (isPackage && BUILD_DIRS.has(entry.name)) out.skipped.push({ what: path, reason: 'build output' })
      else await visitDir(path)
    }
  }
  await visitDir('')
  return out
}

async function git(cwd: string, ...args: string[]): Promise<string | null> {
  try {
    // A hostile repo can set core.fsmonitor to run a command when git lists files.
    const { stdout } = await run('git', ['-c', 'core.fsmonitor=false', ...args], { cwd, maxBuffer: 256 * 1024 * 1024 })
    return stdout
  } catch {
    return null
  }
}

/** Tracked and visible files across the root repo and any repos nested in it, or null without git. */
async function gitView(root: string, nested: string[]) {
  const tracked = new Set<string>()
  const ignored = new Set<string>()
  let found = false
  for (const dir of new Set(['', ...nested])) {
    const cwd = join(root, dir)
    const list = async (...flags: string[]) =>
      (await git(cwd, 'ls-files', '-z', ...flags))?.split('\0').filter(Boolean).map((p) => (dir ? `${dir}/${p}` : p))
    const own = await list()
    if (!own) continue
    // A parent repo that ignores this whole folder says nothing useful about it.
    if (!nested.includes(dir) && (await git(cwd, 'check-ignore', '-q', '.')) !== null) continue
    found = true
    for (const p of own) tracked.add(p)
    for (const p of (await list('-oi', '--exclude-standard')) ?? []) {
      // Files of a nested repo are judged by that repo alone.
      if (!nested.some((n) => n !== dir && n.startsWith(dir) && p.startsWith(`${n}/`))) ignored.add(p)
    }
  }
  return found ? { tracked, ignored } : null
}

/** The bundled scanner's own text, so installed copies of it aren't scanned. */
async function ownText(): Promise<string | null> {
  const self = fileURLToPath(import.meta.url)
  return basename(self) === 'scan.mjs' ? readFile(self, 'utf8') : null
}

export async function loadProject(root: string): Promise<{ project: Project; skipped: Skipped[] }> {
  const { files: onDisk, repos, skipped } = await walk(root)
  const view = await gitView(root, repos)
  const self = await ownText()

  const files: SourceFile[] = []
  const ignored: string[] = []
  let copies = 0
  for (const path of onDisk.filter(isReadable).sort()) {
    // Ignored env files are still read: their names and placement matter to the checks.
    if (view?.ignored.has(path) && !isEnv(path)) {
      ignored.push(path)
      continue
    }
    try {
      const full = join(root, path)
      if (self !== null && basename(path) === 'scan.mjs' && (await readFile(full, 'utf8')) === self) continue
      if (!isLockfile(path) && (await stat(full)).size > MAX_BYTES) {
        skipped.push({ what: path, reason: 'larger than 1 MB' })
        continue
      }
      const text = await readFile(full, 'utf8')
      if (!isLockfile(path) && text.split('\n').some((l) => l.length > MAX_LINE)) {
        skipped.push({ what: path, reason: 'looks minified or generated' })
        continue
      }
      if (isLibraryCopy(path, text)) {
        copies++
        continue
      }
      files.push({ path, text })
    } catch {
      skipped.push({ what: path, reason: 'could not be read' })
    }
  }

  if (copies) skipped.push({ what: `${copies} copied library file(s)`, reason: 'third-party code' })
  if (ignored.length) {
    const more = ignored.length > 3 ? ` and ${ignored.length - 3} more` : ''
    skipped.push({ what: ignored.slice(0, 3).join(', ') + more, reason: 'ignored by git' })
  }
  const partly = files.filter((f) => isPartlySupported(f.path)).length
  if (partly) {
    skipped.push({ what: `${partly} .vue/.svelte/.astro file(s)`, reason: 'only checked for leaked keys and text printed as page code' })
  }
  const unread = new Map<string, number>()
  for (const path of onDisk) {
    const kind = UNREAD_CODE.exec(path)?.[1]
    if (kind && !view?.ignored.has(path)) unread.set(kind, (unread.get(kind) ?? 0) + 1)
  }
  if (unread.size) {
    const list = [...unread].sort().map(([kind, n]) => `${n} .${kind}`).join(' and ')
    skipped.push({ what: `${list} file(s)`, reason: "this scanner can't read this kind of code" })
  }
  return { project: { root, files, tracked: view && view.tracked }, skipped }
}
