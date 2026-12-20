// Usage: node scripts/make-fixture.mjs <fixture name> <target folder>
// Copies a sample app, fills in its fake keys and commits it to a new git repo.
import { execFileSync } from 'node:child_process'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { expandFakes } from './fakes.mjs'

const FIXTURES = join(import.meta.dirname, '../fixtures')

export function makeFixture(name, target) {
  const source = join(FIXTURES, name)
  for (const entry of readdirSync(source, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || entry.name === 'expected.json') continue
    const from = join(entry.parentPath, entry.name)
    // Stored without the dot so it doesn't affect this repo.
    const to = join(target, from.slice(source.length + 1)).replace(/gitignore$/, '.gitignore')
    mkdirSync(dirname(to), { recursive: true })
    writeFileSync(to, expandFakes(readFileSync(from, 'utf8')))
  }
  const git = (...args) => execFileSync('git', ['-c', 'user.name=dev', '-c', 'user.email=dev@example.com', ...args], { cwd: target, stdio: 'ignore' })
  git('init', '-q')
  git('add', '-A')
  git('commit', '-qm', 'initial')
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [name, target] = process.argv.slice(2)
  if (!name || !target) throw new Error('usage: make-fixture.mjs <fixture name> <target folder>')
  makeFixture(name, resolve(target))
}
