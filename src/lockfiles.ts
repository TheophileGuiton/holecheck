import { basename } from 'node:path/posix'
import { parse as parseToml } from 'smol-toml'
import { parse as parseYaml } from 'yaml'
import type { SourceFile } from './types.ts'

export type Ecosystem = 'npm' | 'PyPI'
export interface Dep { name: string; version: string; file: string; line: number; ecosystem?: Ecosystem }

export const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb',
  'poetry.lock', 'uv.lock', 'pdm.lock', 'Pipfile.lock']
export const isRequirements = (path: string) => /(?:^|\/)(?:[\w.-]*requirements[\w.-]*|requirements\/[\w.-]+)\.txt$/.test(path)
export const isLockfile = (path: string) => LOCKFILES.includes(basename(path)) || isRequirements(path)
export const isPythonLock = (path: string) => isRequirements(path) || /(?:^|\/)(?:poetry|uv|pdm|Pipfile)\.lock$/.test(path)

/** PyPI treats `Flask_Login` and `flask-login` as the same package. */
export const pypiName = (name: string) => name.toLowerCase().replace(/[-_.]+/g, '-')

const REQUIREMENT = /^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(?:(={2,3})\s*([^\s;,#\\]+))?/

/** Packages in a requirements file that don't name one exact version. */
export function unpinned(file: SourceFile): string[] {
  return file.text.split(/\r?\n/).flatMap((line) => {
    const m = REQUIREMENT.exec(line)
    return m && !(m[2] && isVersion(m[3])) ? [m[1]!] : []
  })
}

export class UnsupportedLockfile extends Error {}

type Entry = { key: string; name: string; version: string }
type Json = Record<string, any>

const isVersion = (v: unknown): v is string => typeof v === 'string' && /^\d/.test(v)

/** Exact installed versions. Throws when the format is not supported. */
export function readLockfile(file: SourceFile): Dep[] {
  if (isPythonLock(file.path)) return readPython(file)
  const lines = new Map<string, number>()
  file.text.split('\n').forEach((text, i) => {
    const key = normalizeKey(text)
    if (key && !lines.has(key)) lines.set(key, i + 1)
  })
  const deps = new Map<string, Dep>()
  for (const { key, name, version } of entries(file)) {
    if (!isVersion(version)) continue
    const id = `${name}@${version}`
    if (!deps.has(id)) deps.set(id, { name, version, file: file.path, line: lines.get(normalizeKey(key)) ?? 1 })
  }
  return [...deps.values()]
}

/** Makes a lockfile line and its parsed key comparable. */
const normalizeKey = (text: string) => text.trim().split(', ')[0]!.replace(/[":'{]/g, '').trim()

function entries(file: SourceFile): Entry[] {
  switch (basename(file.path)) {
    case 'package-lock.json':
    case 'npm-shrinkwrap.json': {
      const lock = JSON.parse(file.text) as Json
      if (lock.packages) return npmPackages(lock.packages)
      if (lock.dependencies) return npmV1(lock.dependencies)
      return []
    }
    case 'pnpm-lock.yaml': return pnpm(parseYaml(file.text) as Json)
    case 'yarn.lock': return /^__metadata:/m.test(file.text) ? yarnBerry(parseYaml(file.text) as Json) : yarnV1(file.text)
    default: throw new UnsupportedLockfile('this lockfile format is not supported yet')
  }
}

function readPython(file: SourceFile): Dep[] {
  const deps = new Map<string, Dep>()
  const add = (rawName: string, version: unknown, line: number) => {
    const name = pypiName(rawName)
    if (isVersion(version)) deps.set(`${name}@${version}`, { name, version, file: file.path, line, ecosystem: 'PyPI' })
  }
  const lines = file.text.split(/\r?\n/)
  if (isRequirements(file.path)) {
    lines.forEach((line, i) => {
      const m = REQUIREMENT.exec(line)
      if (m?.[3]) add(m[1]!, m[3], i + 1)
    })
  } else if (basename(file.path) === 'Pipfile.lock') {
    const lock = JSON.parse(file.text) as Json
    for (const [name, d] of Object.entries<Json>({ ...lock.develop, ...lock.default })) {
      add(name, String(d.version ?? '').replace(/^==/, ''), lines.findIndex((l) => l.includes(`"${name}"`)) + 1 || 1)
    }
  } else {
    const at = new Map<string, number>()
    lines.forEach((l, i) => {
      const m = /^name = "([^"]+)"/.exec(l)
      if (m && !at.has(m[1]!)) at.set(m[1]!, i + 1)
    })
    for (const p of (parseToml(file.text).package ?? []) as Json[]) {
      const source = p.source ?? {}
      // Code from this computer or from git isn't the package of that name on PyPI.
      const local = /^(?:directory|file|git|url)$/.test(source.type ?? '') || ['virtual', 'editable', 'directory', 'path', 'git', 'url'].some((k) => k in source)
      if (!local) add(p.name, p.version, at.get(p.name) ?? 1)
    }
  }
  return [...deps.values()]
}

function npmPackages(packages: Json): Entry[] {
  return Object.entries(packages).flatMap(([key, p]) => {
    const at = key.lastIndexOf('node_modules/')
    if (at === -1 || p.link || String(p.resolved ?? '').startsWith('file:')) return []
    return [{ key, name: p.name ?? key.slice(at + 'node_modules/'.length), version: p.version }]
  })
}

function npmV1(dependencies: Json): Entry[] {
  return Object.entries(dependencies).flatMap(([name, d]) => [
    { key: name, name, version: d.version },
    ...(d.dependencies ? npmV1(d.dependencies) : []),
  ])
}

function pnpm(lock: Json): Entry[] {
  if (!(parseFloat(lock.lockfileVersion) >= 6)) throw new UnsupportedLockfile('this pnpm lockfile is too old; run a newer pnpm to update it')
  return Object.keys(lock.packages ?? {}).flatMap((key) => {
    const m = /^\/?((?:@[^/]+\/)?[^@/]+)@(\d[^(]*)/.exec(key)
    return m ? [{ key, name: m[1]!, version: m[2]! }] : []
  })
}

function yarnV1(text: string): Entry[] {
  if (/^<{7} /m.test(text)) throw new UnsupportedLockfile('the lockfile has merge conflicts')
  // Blocks look like `name@range, name@range:` followed by `  version "1.2.3"`.
  return [...text.matchAll(/^(\S.*):\r?\n {2}version "([^"]+)"/gm)].flatMap(([, header, version]) => {
    const key = header!.split(', ')[0]!.replace(/"/g, '')
    const m = /^((?:@[^/]+\/)?[^@]+)@(?:npm:((?:@[^/]+\/)?[^@]+)@)?(.*)$/.exec(key)
    if (!m || /^(?:file|link|portal):/.test(m[3]!)) return []
    return [{ key, name: m[2] ?? m[1]!, version: version! }]
  })
}

function yarnBerry(lock: Json): Entry[] {
  return Object.entries(lock).flatMap(([key, d]) => {
    const m = /^((?:@[^/]+\/)?[^@]+)@(?:npm|patch):/.exec(d.resolution ?? '')
    return m ? [{ key, name: m[1]!, version: String(d.version) }] : []
  })
}
