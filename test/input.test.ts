import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { checkInput } from '../src/checks/input.ts'
import { loadProject } from '../src/files.ts'
import { project } from './helpers.ts'

const rules = async (files: Record<string, string>) => {
  const { project: p } = await loadProject(await project(files))
  const { findings } = await checkInput(p)
  expect(findings.every((f) => f.needsReview)).toBe(true)
  return findings.map((f) => `${f.rule} ${f.severity} ${f.file}:${f.line}`)
}
const inFile = (text: string, path = 'lib/a.tsx') => rules({ [path]: text })
const cp = "import { exec, execFile, spawn } from 'node:child_process'\n"

describe('sql-from-string', () => {
  test.each([
    'db.query("select * from u where id=" + id)',
    'db.query(`SELECT * FROM u WHERE id=${id}`)',
    'prisma.$queryRawUnsafe(`select * from u where id = ${id}`)',
    'db.execute(sql.raw(`delete from u where id = ${id}`))',
    'const q = `select * from u where id=${id}`; db.query(q)',
  ])('catches %s', async (text) => { expect(await inFile(text)).toEqual(['sql-from-string critical lib/a.tsx:1']) })
  test.each([
    'db.query("select * from u where id = $1", [id])',
    'db.query("select * " + "from u")',
    'db.execute(sql`select * from u where id = ${id}`)',
    'prisma.$queryRaw`select * from u where id = ${id}`',
    'console.log(`select a color, ${name}`)',
  ])('ignores %s', async (text) => { expect(await inFile(text)).toEqual([]) })
})

describe('dynamic-code', () => {
  test.each(['eval(x)', 'new Function(x)', 'new Function("a", body)'])('catches %s', async (text) => {
    expect(await inFile(text)).toEqual(['dynamic-code critical lib/a.tsx:1'])
  })
  test.each(['eval("1+1")', 'new Function("return 1")', 'model.eval(x)'])('ignores %s', async (text) => {
    expect(await inFile(text)).toEqual([])
  })
})

describe('shell-with-variable', () => {
  test.each([
    cp + 'exec(`convert ${f}`)',
    cp + "spawn('convert ' + f, { shell: true })",
    "import * as cp from 'child_process'\ncp.execSync('rm ' + f)",
    "const { exec } = require('child_process')\nexec(cmd)",
    "import { exec } from 'child_process'; const run = promisify(exec)\nrun(`convert ${f}`)",
  ])('catches %j', async (text) => { expect(await inFile(text)).toEqual(['shell-with-variable critical lib/a.tsx:2']) })
  test.each([
    cp + "execFile('convert', [f])", cp + "exec('ls -la')", cp + "spawn('convert', [f])", '/a/.exec(s)', 'exec(s)',
  ])('ignores %j', async (text) => { expect(await inFile(text)).toEqual([]) })
})

describe('raw-html', () => {
  const el = (html: string) => `const a = <div dangerouslySetInnerHTML={{ __html: ${html} }} />`
  test.each(['post.body', 'marked(post.body)', '`<b>${name}</b>`'])('catches %s', async (html) => {
    expect(await inFile(el(html))).toEqual(['raw-html high lib/a.tsx:1'])
  })
  test.each(["'<b>hi</b>'", 'DOMPurify.sanitize(x)', 'sanitizeHtml(x)'])('ignores %s', async (html) => {
    expect(await inFile(el(html))).toEqual([])
  })
  test('ignores a value sanitized one line earlier', async () => {
    expect(await inFile(`function P() { const clean = DOMPurify.sanitize(x); return <p dangerouslySetInnerHTML={{ __html: clean }} /> }`)).toEqual([])
  })
  test('ignores structured data, catches the same in a plain tag', async () => {
    expect(await inFile('const a = <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(d) }} />')).toEqual([])
    expect(await inFile(el('JSON.stringify(d)'))).toHaveLength(1)
  })
})

describe('request-to-user-url', () => {
  test.each([
    "fetch(searchParams.get('url'))", 'fetch(req.body.url)', 'axios.get(req.query.url)', 'axios(req.query.url)',
    'async function f() { const { url } = await req.json(); await fetch(url) }',
    "async function f() { const u = request.nextUrl.searchParams.get('u'); await fetch(u) }",
    'fetch(`https://${req.query.host}/x`)',
  ])('catches %s', async (text) => { expect(await inFile(text, 'server/a.ts')).toEqual(['request-to-user-url high server/a.ts:1']) })
  test.each([
    "fetch('https://api.x.com')", 'fetch(`https://api.x.com/u/${req.query.id}`)', 'fetch(process.env.API_URL)',
    "'use client'\nfetch(searchParams.get('url'))",
  ])('ignores %j', async (text) => { expect(await inFile(text, 'server/a.ts')).toEqual([]) })
})

describe('unsigned-webhook', () => {
  const path = 'app/api/webhooks/stripe/route.ts'
  test('catches Next.js and Express webhooks', async () => {
    expect(await inFile('export async function POST(req) { await save(await req.json()) }', path)).toEqual([`unsigned-webhook high ${path}:1`])
    expect(await inFile("app.post('/webhook/stripe', (req) => save(req.body))", 'server.ts')).toEqual(['unsigned-webhook high server.ts:1'])
  })
  test.each(['stripe.webhooks.constructEvent(b, s, k)', 'verifySignature(b)', "createHmac('sha256', k)", 'timingSafeEqual(a, b)'])(
    'ignores one calling %s', async (call) => {
      expect(await inFile(`export async function POST(req) { ${call}; await save() }`, path)).toEqual([])
    })
  test('ignores webhook files that receive nothing', async () => {
    expect(await inFile('export async function GET() {}', path)).toEqual([])
    expect(await inFile('export const x = 1', 'lib/webhook.ts')).toEqual([])
  })
})

test('text inside quoted code is left out', async () => {
  const { project: p } = await loadProject(await project({ 'a.ts': 'eval(run(x, "{{FAKE_OPENAI}}"))' }))
  const [f] = (await checkInput(p)).findings
  expect(f!.evidence).toBe('eval(run(x, "..."))')
})

test('the built scanner runs every check and honours --only', async () => {
  const cli = join(import.meta.dirname, '../skills/check-app-security/scripts/scan.mjs')
  const root = await project({ 'a.ts': 'eval(x)' })
  const run = (...args: string[]) => JSON.parse(spawnSync(process.execPath, [cli, root, ...args], { encoding: 'utf8' }).stdout)
  expect(run('--offline').checked).toEqual(['secrets', 'access', 'input', 'settings'])
  expect(run('--offline').findings).toHaveLength(1)
  expect(run('--only', 'secrets').checked).toEqual(['secrets'])
})
