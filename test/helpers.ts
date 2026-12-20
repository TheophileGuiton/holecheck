import { execFileSync } from 'node:child_process'
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { expandFakes } from '../scripts/fakes.mjs'

export { expandFakes }

export function git(cwd: string, ...args: string[]): void {
  execFileSync('git', args, { cwd, stdio: 'ignore' })
}

/** Writes files into a fresh temp dir. With git, every non-ignored file is tracked. */
export async function project(
  files: Record<string, string>,
  o: { git?: boolean; dirName?: string } = {},
): Promise<string> {
  const root = join(await mkdtemp(join(tmpdir(), 'holecheck-')), o.dirName ?? 'app')
  await mkdir(root, { recursive: true })
  for (const [path, text] of Object.entries(files)) {
    await mkdir(dirname(join(root, path)), { recursive: true })
    await writeFile(join(root, path), expandFakes(text))
  }
  if (o.git) {
    git(root, 'init', '-q')
    git(root, 'add', '-A')
  }
  return root
}
