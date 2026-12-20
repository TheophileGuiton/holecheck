import { pypiName, type Dep, type Ecosystem } from './lockfiles.ts'
import type { Severity } from './types.ts'

export interface Vuln { id: string; summary: string; severity: Severity; fixed: string | null }

const API = 'https://api.osv.dev/v1'
const BATCH = 1000
const PARALLEL = 10
const TIMEOUT_MS = 15_000
const SEVERITY: Record<string, Severity> = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', LOW: 'low' }

interface Query { package: { name: string; ecosystem: Ecosystem }; version: string; page_token?: string }
interface Advisory {
  id: string
  summary?: string
  withdrawn?: string
  aliases?: string[]
  database_specific?: { severity?: string }
  affected?: { package?: { name?: string }; ranges?: { type?: string; events?: { fixed?: string }[] }[] }[]
}

export const depKey = (d: Pick<Dep, 'name' | 'version' | 'ecosystem'>) => `${d.ecosystem ?? 'npm'}:${d.name}@${d.version}`

/** Known vulnerabilities, keyed by `depKey`. Sends package names and versions only. */
export async function queryOsv(deps: Dep[], fetchFn: typeof fetch = fetch): Promise<Map<string, Vuln[]>> {
  const request = async (path: string, body?: unknown) => {
    const send = () => fetchFn(API + path, {
      signal: AbortSignal.timeout(TIMEOUT_MS),
      ...(body ? { method: 'POST', body: JSON.stringify(body) } : {}),
    })
    // One dropped connection shouldn't cost the whole package check.
    const res = await send().catch(send)
    if (!res.ok) throw new Error(`OSV answered ${res.status}`)
    return res.json() as Promise<any>
  }

  const unique = [...new Map(deps.map((d) => [depKey(d), d])).values()]
  let queries: Query[] = unique.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem ?? 'npm' }, version: d.version }))
  const idsByDep = new Map<string, string[]>()
  while (queries.length) {
    const batch = queries.slice(0, BATCH)
    queries = queries.slice(BATCH)
    const { results } = await request('/querybatch', { queries: batch })
    batch.forEach((q, i) => {
      const key = depKey({ ...q.package, version: q.version })
      const ids = (results[i]?.vulns ?? []).map((v: { id: string }) => v.id)
      if (ids.length) idsByDep.set(key, [...(idsByDep.get(key) ?? []), ...ids])
      if (results[i]?.next_page_token) queries.push({ ...q, page_token: results[i].next_page_token })
    })
  }

  const ids = [...new Set([...idsByDep.values()].flat())]
  const advisories = new Map<string, Advisory>()
  for (let i = 0; i < ids.length; i += PARALLEL) {
    await Promise.all(ids.slice(i, i + PARALLEL).map(async (id) => {
      advisories.set(id, await request(`/vulns/${encodeURIComponent(id)}`))
    }))
  }

  const out = new Map<string, Vuln[]>()
  for (const dep of unique) {
    const ids = idsByDep.get(depKey(dep)) ?? []
    const vulns = ids.flatMap((id) => {
      const a = advisories.get(id)!
      // Python problems are often listed twice; the GitHub record says more.
      const isCopy = id.startsWith('PYSEC-') && a.aliases?.some((other) => ids.includes(other))
      return a.withdrawn || isCopy ? [] : [toVuln(a, dep)]
    })
    if (vulns.length) out.set(depKey(dep), vulns)
  }
  return out
}

function toVuln(a: Advisory, { name, version, ecosystem }: Dep): Vuln {
  const fixes = (a.affected ?? [])
    .filter((x) => (ecosystem === 'PyPI' ? pypiName(x.package?.name ?? '') : x.package?.name) === name)
    .flatMap((x) => x.ranges ?? [])
    .filter((r) => r.type !== 'GIT')
    .flatMap((r) => r.events ?? [])
    .flatMap((e) => (e.fixed && compareVersions(e.fixed, version) > 0 ? [e.fixed] : []))
    .sort(compareVersions)
  // MAL- records are packages published to attack their users.
  const severity = a.id.startsWith('MAL-') ? 'critical' : (SEVERITY[a.database_specific?.severity ?? ''] ?? 'medium')
  return { id: a.id, summary: a.summary ?? 'Known vulnerability', severity, fixed: fixes[0] ?? null }
}

function compareVersions(a: string, b: string): number {
  const [coreA, preA] = split(a)
  const [coreB, preB] = split(b)
  for (let i = 0; i < Math.max(coreA.length, coreB.length); i++) {
    const diff = (coreA[i] ?? 0) - (coreB[i] ?? 0)
    if (diff) return diff
  }
  if (preA === preB) return 0
  if (!preA) return 1 // a release is newer than its own prereleases
  if (!preB) return -1
  return preA.localeCompare(preB, 'en', { numeric: true })
}

function split(v: string): [number[], string] {
  const [core = '', ...pre] = v.split('+')[0]!.split('-')
  return [core.split('.').map((n) => parseInt(n, 10) || 0), pre.join('-')]
}
