import { execFile, spawn } from 'node:child_process'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { promisify } from 'node:util'
import { isReadable, loadProject } from './files.ts'

const run = promisify(execFile)
const MAX_BYTES = 20_000_000

export async function git(cwd: string, ...args: string[]): Promise<string> {
  const { stdout } = await run('git', ['-c', 'core.fsmonitor=false', ...args], { cwd, maxBuffer: 256 * 1024 * 1024 })
  return stdout
}

/** The full id of a commit, or null when this copy of the repository doesn't have it. */
export const findCommit = (root: string, name: string): Promise<string | null> =>
  git(root, 'rev-parse', '--verify', '--quiet', '--end-of-options', `${name}^{commit}`).then((s) => s.trim() || null, () => null)

/**
 * Loads the project as it was in an earlier commit. The files come straight from git's storage,
 * so no filter, hook or setting of the project runs. Call `done` to delete the temporary copy.
 */
export async function oldVersion(root: string, commit: string) {
  const folder = await mkdtemp(join(tmpdir(), 'holecheck-old-'))
  const done = () => rm(folder, { recursive: true, force: true })
  try {
    // Run inside a subfolder, git lists only that folder, with paths relative to it.
    const files = (await git(root, 'ls-tree', '-r', '-l', '-z', commit)).split('\0').flatMap((row) => {
      const m = /^100\d+ blob ([0-9a-f]+) +(\d+)\t([\s\S]+)$/.exec(row)
      return m && Number(m[2]) <= MAX_BYTES && !m[3]!.split('/').includes('..') ? [{ id: m[1]!, path: m[3]! }] : []
    })
    const wanted = files.filter((f) => isReadable(f.path))
    const texts = await contents(root, wanted.map((f) => f.id))
    for (const [i, file] of wanted.entries()) {
      await mkdir(dirname(join(folder, file.path)), { recursive: true })
      await writeFile(join(folder, file.path), texts[i]!)
    }
    const loaded = await loadProject(folder)
    // Everything in a commit is saved in git, by definition.
    loaded.project.tracked = new Set(files.map((f) => f.path))
    return { loaded, done }
  } catch (e) {
    await done()
    throw e
  }
}

/** Reads many stored files in one go. */
async function contents(cwd: string, ids: string[]): Promise<Buffer[]> {
  if (!ids.length) return []
  const child = spawn('git', ['cat-file', '--batch'], { cwd, stdio: ['pipe', 'pipe', 'ignore'] })
  const chunks: Buffer[] = []
  child.stdout.on('data', (c: Buffer) => chunks.push(c))
  child.stdin.on('error', () => {})
  child.stdin.end(`${ids.join('\n')}\n`)
  await new Promise<void>((resolve, reject) => {
    child.on('error', reject)
    child.on('close', (code) => (code === 0 ? resolve() : reject(new Error('git could not read the earlier version'))))
  })
  const all = Buffer.concat(chunks)
  let at = 0
  return ids.map(() => {
    const end = all.indexOf(10, at)
    const size = Number(all.toString('utf8', at, end).split(' ')[2])
    if (!Number.isInteger(size)) throw new Error('git could not read the earlier version')
    at = end + 1 + size + 1
    return all.subarray(end + 1, end + 1 + size)
  })
}
