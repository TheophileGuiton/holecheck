// Regressions from the pre-release review: each input once gave a wrong result.
import { spawnSync } from 'node:child_process'
import { chmod, mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { scan } from '../src/scan.ts'
import type { Category } from '../src/types.ts'
import { expandFakes, git, project } from './helpers.ts'

const CLI = join(import.meta.dirname, '../skills/check-app-security/scripts/scan.mjs')
const KEY = 'const k = "{{FAKE_STRIPE_LIVE}}"'
const run = (root: string, ...only: Category[]) => scan(root, { offline: true, ...(only.length ? { only } : {}) })
const rulesIn = async (files: Record<string, string>, ...only: Category[]) =>
  (await run(await project(files), ...only)).findings.map((f) => `${f.rule} ${f.file}`)

describe('nothing is silently left out', () => {
  test('scans a git repo nested in another', async () => {
    const root = await project({ 'a.js': '1', 'web/src/pay.js': KEY })
    git(join(root, 'web'), 'init', '-q'); git(join(root, 'web'), 'add', '-A'); git(root, 'init', '-q')
    expect((await run(root)).findings.map((f) => f.file)).toEqual(['web/src/pay.js'])
  })
  test('scans a folder that a parent repo ignores', async () => {
    const outer = await project({ '.gitignore': '*', 'app/pay.js': KEY })
    git(outer, 'init', '-q')
    expect((await run(join(outer, 'app'))).findings).toHaveLength(1)
  })
  test('says which files git ignores', async () => {
    const root = await project({ '.gitignore': 'gen/', 'gen/a.js': '1', 'b.js': '1' }, { git: true })
    expect((await run(root)).skipped).toContainEqual({ what: 'gen/a.js', reason: 'ignored by git' })
  })
  test('an empty folder is not a clean result', async () => {
    expect(await run(await project({}))).toMatchObject({ incomplete: true, checked: [], filesRead: 0 })
  })
  test('does not claim code checks when there is no code', async () => {
    const r = await run(await project({ 'config.json': '{}' }))
    expect(r.checked).toEqual(['secrets'])
    expect(r.skipped.map((s) => s.what)).toEqual(expect.arrayContaining(['access', 'input']))
  })
  test('one unreadable folder does not stop the scan', async () => {
    const root = await project({ 'a.js': KEY, 'pgdata/x': '1' })
    await chmod(join(root, 'pgdata'), 0)
    const r = await run(root)
    await chmod(join(root, 'pgdata'), 0o755)
    expect(r.findings).toHaveLength(1)
    expect(r.skipped).toContainEqual({ what: 'pgdata', reason: 'could not be read' })
  })
  test('reads routes named build or out, but not build output', async () => {
    const r = await run(await project({
      'package.json': '{}', 'dist/a.js': KEY, 'app/api/build/route.ts': 'export async function DELETE() {}',
    }))
    expect(r.findings.map((f) => f.file)).toEqual(['app/api/build/route.ts'])
    expect(r.skipped).toContainEqual({ what: 'dist', reason: 'build output' })
  })
  test('a repo cannot hide code in a folder named after this skill', async () => {
    expect(await rulesIn({ 'skills/check-app-security/a.js': KEY })).toHaveLength(1)
  })
  test('the installed scanner ignores exact copies of itself', async () => {
    const root = await project({ 'a.js': '1' })
    await mkdir(join(root, '.claude/skills/check-app-security/scripts'), { recursive: true })
    const { readFile } = await import('node:fs/promises')
    await writeFile(join(root, '.claude/skills/check-app-security/scripts/scan.mjs'), await readFile(CLI))
    const r = JSON.parse(spawnSync(process.execPath, [CLI, root, '--offline'], { encoding: 'utf8' }).stdout)
    expect(r.findings).toEqual([])
  })
  test('reads .mts, .html and .vue files for keys', async () => {
    expect(await rulesIn({ 'a.mts': KEY, 'index.html': `<script>${KEY}</script>`, 'b.vue': `<script>${KEY}</script>` }, 'secrets')).toHaveLength(3)
  })
  test('names each app without a lockfile', async () => {
    const { makePackagesCheck } = await import('../src/checks/packages.ts')
    const pkg = '{"dependencies":{"x":"1"}}'
    const root = await project({ 'a/package.json': pkg, 'a/package-lock.json': '{"packages":{}}', 'b/package.json': pkg })
    const empty = (async () => new Response('{"results":[]}')) as typeof fetch
    const r = await scan(root, { offline: false }, { packages: makePackagesCheck(empty) })
    expect(r.skipped.map((s) => s.what)).toEqual(['b/package.json'])
  })
})

describe('no secret is printed', () => {
  test.each([
    'exec(`PGPASSWORD=Sup3rSecretPw99 pg_dump -h ${process.argv[2]}`)',
    'exec(`curl -H "apikey: {{FAKE_SERVICE_JWT}}" ${x}`)',
    'exec("{{FAKE_OPENAI_OLD}}" + x)',
    'exec(/* Sup3rSecretPw99 */ x)',
  ])('%s', async (code) => {
    const out = JSON.stringify(await run(await project({ 'a.js': `import { exec } from 'child_process'\n${code}` })))
    expect(out).toContain('shell-with-variable')
    for (const secret of ['Sup3rSecretPw99', expandFakes('{{FAKE_SERVICE_JWT}}'), expandFakes('{{FAKE_OPENAI_OLD}}')]) expect(out).not.toContain(secret)
  })
  test('a broken lockfile is not quoted', async () => {
    const { makePackagesCheck } = await import('../src/checks/packages.ts')
    const r = await scan(await project({ 'package-lock.json': 'Sup3rSecretPw99' }), { offline: false }, { packages: makePackagesCheck() })
    expect(JSON.stringify(r)).not.toContain('Sup3r')
  })
  test('database passwords are found but not shown', async () => {
    const out = JSON.stringify(await run(await project({ 'db.ts': 'connect("{{FAKE_DB_URL}}")' })))
    expect(out).toContain('secret-in-code')
    expect(out).not.toContain('Sup3rSecretPw99')
  })
})

describe('likely keys', () => {
  test.each(['FAKE_SERVICE_JWT', 'FAKE_GOOGLE', 'FAKE_OPENAI_OLD', 'FAKE_WEBHOOK_SECRET', 'FAKE_RESEND'])('finds %s in code', async (k) => {
    expect(await rulesIn({ 'a.ts': `const k = "{{${k}}}"` }, 'secrets')).toEqual(['secret-in-code a.ts'])
  })
  test.each(['{{FAKE_ANON_JWT}}', 'postgresql://postgres:postgres@localhost:5432/x', 'postgres://user:${PASS}@db.example.com/x'])('ignores %s', async (v) => {
    expect(await rulesIn({ 'a.ts': `const k = "${v}"` }, 'secrets')).toEqual([])
  })
  test('finds a real secret under a public name', async () => {
    expect(await rulesIn({ '.env.local': 'NEXT_PUBLIC_STRIPE_KEY={{FAKE_STRIPE_LIVE}}' }, 'secrets')).toEqual(['secret-in-public-env .env.local'])
    expect(await rulesIn({ '.env.local': 'VITE_SUPABASE_KEY={{FAKE_SERVICE_JWT}}' }, 'secrets')).toHaveLength(1)
    expect(await rulesIn({ '.env.local': 'VITE_SUPABASE_KEY={{FAKE_ANON_JWT}}\nVITE_FIREBASE_API_KEY={{FAKE_GOOGLE}}' }, 'secrets')).toEqual([])
  })
  test.each(['VITE_GEMINI_API_KEY', 'NEXT_PUBLIC_OPENAI_KEY', 'NEXT_PUBLIC_RESEND_API_KEY'])('recognises %s', async (n) => {
    expect(await rulesIn({ 'a.ts': `f(env.${n})` }, 'secrets')).toHaveLength(1)
  })
})

describe('other ways to write the same hole', () => {
  const CP = "import { exec } from 'child_process'; import * as cp from 'child_process'\n"
  test.each([
    ['sql-from-string', `let q = 'SELECT * FROM u WHERE 1=1'; q += " AND n='" + req.query.n + "'"; db.query(q)`],
    ['sql-from-string', 'let q; q = `SELECT * FROM u WHERE n=${req.query.n}`; db.query(q)'],
    ['sql-from-string', 'db.query({ text: `SELECT * FROM u WHERE n=${req.query.n}` })'],
    ['shell-with-variable', "require('child_process').exec('ping ' + req.query.h)"],
    ['shell-with-variable', "const run = promisify(require('child_process').exec); run('ping ' + h)"],
    ['shell-with-variable', CP + "let c = 'ls '; c += req.query.d; exec(c)"],
    ['shell-with-variable', CP + "const name = 'x'; function f(name) { exec(name) }"],
    ['shell-with-variable', CP + "cp.spawn('sh', ['-c', req.query.h])"],
    ['request-to-user-url', 'async function f() { const body = await request.json(); const u = body.url; await fetch(u) }'],
    ['request-to-user-url', "fetch(new URL(request.url).searchParams.get('url'))"],
    ['request-to-user-url', "fetch(c.req.query('url'))"],
  ])('%s: %s', async (rule, code) => {
    expect(await rulesIn({ 'a.ts': code }, 'input')).toEqual([`${rule} a.ts`])
  })
  test.each([
    "let q = 'select * from u'; q += ' limit 10'; db.query(q)",
    CP + "cp.spawn('sh', ['-c', 'ls -la'])",
    'const u = `https://api.x.com/u/${req.query.id}`; fetch(u)',
    'fetch(`${process.env.API_URL}/u/${req.query.id}`)',
    "fetch(new URL('/api/x', request.url))",
  ])('still ignores %j', async (code) => { expect(await rulesIn({ 'a.ts': code }, 'input')).toEqual([]) })
})

describe('database rules', () => {
  const sql = (files: Record<string, string>) => rulesIn({ 'package.json': '{"dependencies":{"@supabase/supabase-js":"2"}}', ...files }, 'access')
  const create = 'create table profiles (id int);'
  const rls = 'alter table profiles enable row level security;'
  test('reads SQL outside the supabase folder in Supabase projects', async () => {
    expect(await sql({ 'schema.sql': create })).toEqual(['table-without-rls schema.sql'])
  })
  test.each<[string, Record<string, string>]>([
    ['access rules in an earlier-sorting file', { 'supabase/rls.sql': rls, 'supabase/schema.sql': create }],
    ['unpadded numbers', { 'supabase/2_a.sql': create, 'supabase/10_rls.sql': `${rls} alter table profiles disable row level security; ${rls}` }],
    ['several tables dropped at once', { 'supabase/a.sql': 'create table a (i int); create table b (i int); drop table if exists a, public.b cascade;' }],
    ['a renamed table', { 'supabase/a.sql': 'create table c (i int); alter table c rename to profiles; ' + rls }],
    ['dashes inside text', { 'supabase/a.sql': `create table profiles (a text default '--'); ${rls}` }],
  ])('no false alarm for %s', async (_, files) => { expect(await sql(files)).toEqual([]) })
  test.each<[string, string, string]>([
    ['an unlogged table', 'create unlogged table profiles (id int);', 'table-without-rls'],
    ['rules switched off for a table made elsewhere', 'alter table profiles disable row level security;', 'table-without-rls'],
    ['a rule that only needs a login', "create policy p on t for update using (auth.role() = 'authenticated');", 'policy-always-true'],
  ])('finds %s', async (_, text, rule) => { expect(await sql({ 'supabase/a.sql': text })).toEqual([`${rule} supabase/a.sql`]) })
})

describe('routes and actions', () => {
  test.each<[string, string, string, number]>([
    ['CommonJS handler', 'pages/api/del.js', 'module.exports = async (req, res) => { await db.del() }', 1],
    ['wrapped action', 'app/actions.ts', "'use server'\nexport const a = actionClient.schema(s).action(async () => {})\nexport const b = cache(async () => {})", 2],
    ['protected wrapped action', 'app/actions.ts', "'use server'\nexport const a = authActionClient.schema(s).action(async () => {})", 0],
    ['other methods on a webhook path', 'app/api/webhooks/route.ts', 'export async function GET() {}\nexport async function DELETE() {}\nexport async function POST() {}', 2],
    ['Supabase Edge Function', 'supabase/functions/del/index.ts', 'Deno.serve(async (req) => { await db.del() })', 1],
    ['protected Edge Function', 'supabase/functions/del/index.ts', 'Deno.serve(async (req) => { await supabase.auth.getUser(t); await db.del() })', 0],
  ])('%s', async (_, path, code, count) => { expect(await rulesIn({ [path]: code }, 'access')).toHaveLength(count) })

  test('server code in a Vite project is treated as server code', async () => {
    const files = { 'package.json': '{"devDependencies":{"vite":"5"}}', 'src/server/index.ts': 'use(process.env.SUPABASE_SERVICE_ROLE_KEY); fetch(req.query.url)' }
    expect(await rulesIn(files)).toEqual(['request-to-user-url src/server/index.ts'])
  })
})

test('ids do not change while the hole is still open', async () => {
  const path = 'app/api/x/route.ts'
  const idOfDelete = async (files: Record<string, string>) =>
    (await run(await project(files), 'access')).findings.find((f) => f.evidence.startsWith('DELETE'))!.id
  const open = 'export async function GET() {}\nexport async function DELETE() {}'
  const before = await idOfDelete({ [path]: open })
  expect(await idOfDelete({ [path]: open, 'middleware.ts': 'export function middleware() {}' })).toBe(before)
  expect(await idOfDelete({ [path]: 'export async function GET() { await auth() }\nexport async function DELETE() {}' })).toBe(before)
})

describe('hostile files', () => {
  test('cannot stall the scanner', async () => {
    const start = Date.now()
    await run(await project({
      'supabase/a.sql': '/*\n'.repeat(300_000),
      'b.ts': `db.query(\`${'select\n'.repeat(120_000)}\${x}\`)`,
    }))
    expect(Date.now() - start).toBeLessThan(4000)
  }, 60_000)
  test('cannot switch off checks for other files', async () => {
    const deep = `const x = ${'a +\n'.repeat(9000)}a\ndb.query(${'a +\n'.repeat(9000)}a)`
    expect(await rulesIn({ 'deep.ts': deep, 'a.ts': 'eval(x)' }, 'input', 'access')).toEqual(['dynamic-code a.ts'])
  })
})
