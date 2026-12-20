import { describe, expect, test } from 'vitest'
import { checkSecrets } from '../src/checks/secrets.ts'
import { loadProject } from '../src/files.ts'
import { scan } from '../src/scan.ts'
import { expandFakes, project } from './helpers.ts'

async function check(files: Record<string, string>, git = true) {
  const { project: p } = await loadProject(await project(files, { git }))
  return checkSecrets(p)
}
const rules = async (files: Record<string, string>, git = true) =>
  (await check(files, git)).findings.map((f) => `${f.rule} ${f.severity} ${f.file}:${f.line}`)

describe('secret-in-code', () => {
  test.each([
    'FAKE_STRIPE_LIVE', 'FAKE_STRIPE_RESTRICTED', 'FAKE_AWS', 'FAKE_GITHUB', 'FAKE_GITHUB_PAT',
    'FAKE_OPENAI', 'FAKE_ANTHROPIC', 'FAKE_SLACK', 'FAKE_PRIVATE_KEY', 'FAKE_SUPABASE',
  ])('catches %s', async (fake) => {
    expect(await rules({ 'src/pay.ts': `// pay\nconst k = "{{${fake}}}"` }))
      .toEqual(['secret-in-code critical src/pay.ts:2'])
  })
  test.each([
    'const k = "sk_live_your_key_here_please"',
    'const k = "sk_live_xxxxxxxxxxxxxxxxxxxxxxxx"',
    'const k = "AKIAIOSFODNN7EXAMPLE"',
    'const k = "{{FAKE_STRIPE_PUBLIC}}"',
    'const k = process.env.STRIPE_KEY',
  ])('ignores %s', async (line) => {
    expect(await rules({ 'src/pay.ts': line })).toEqual([])
  })
  test('catches a real key pasted into an example env file', async () => {
    expect(await rules({ '.env.example': 'STRIPE={{FAKE_STRIPE_LIVE}}' })).toEqual(['secret-in-code critical .env.example:1'])
  })
  test('ignores a key kept in an ignored env file', async () => {
    expect(await rules({ '.gitignore': '.env.local', '.env.local': 'STRIPE={{FAKE_STRIPE_LIVE}}' })).toEqual([])
  })
})

describe('secret-in-public-env', () => {
  test('catches references in code, once per file', async () => {
    expect(await rules({ 'a.ts': 'f(process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY)\ng(process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY)' }))
      .toEqual(['secret-in-public-env critical a.ts:1'])
    expect(await rules({ 'a.ts': 'import.meta.env.VITE_OPENAI_API_KEY' })).toEqual(['secret-in-public-env critical a.ts:1'])
  })
  test('catches values in env files, even ignored ones', async () => {
    expect(await rules({ '.gitignore': '.env', '.env': 'A=1\nVITE_OPENAI_API_KEY={{FAKE_OPENAI}}' }))
      .toEqual(['secret-in-public-env critical .env:2'])
  })
  test.each(['NEXT_PUBLIC_SUPABASE_ANON_KEY', 'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY', 'NEXT_PUBLIC_PASSWORD_MIN_LENGTH'])(
    'ignores %s', async (name) => {
      expect(await rules({ 'a.ts': `process.env.${name}` })).toEqual([])
    })
})

describe('env-file-tracked', () => {
  test('catches a tracked env file with values', async () => {
    expect(await rules({ '.env': '# local\nDB_PASS=hunter2' })).toEqual(['env-file-tracked high .env:2'])
  })
  test('ignores examples, empty values and ignored files', async () => {
    expect(await rules({ '.env.example': 'DB_PASS=your-password' })).toEqual([])
    expect(await rules({ '.env': 'DB_PASS=\nOTHER=""' })).toEqual([])
    expect(await rules({ '.gitignore': '.env', '.env': 'DB_PASS=hunter2' })).toEqual([])
  })
  test('ignores files holding only public settings', async () => {
    expect(await rules({ '.env': 'NEXT_PUBLIC_SITE_URL=https://a.com\nNODE_ENV=production\nPORT=3000' })).toEqual([])
  })
  test('is listed as skipped without git', async () => {
    const r = await check({ '.env': 'DB_PASS=hunter2' }, false)
    expect(r.findings).toEqual([])
    expect(r.skipped.map((s) => s.what)).toContain('env-file-tracked')
  })
})

describe('service-role-in-client', () => {
  const use = 'createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY)'
  test('catches it in a client component', async () => {
    expect(await rules({ 'app/x.tsx': `// note\n'use client'\n${use}` })).toEqual(['service-role-in-client critical app/x.tsx:3'])
  })
  test('catches it in Vite browser code', async () => {
    expect(await rules({ 'web/package.json': '{"devDependencies":{"vite":"5"}}', 'web/src/db.ts': use }))
      .toEqual(['service-role-in-client critical web/src/db.ts:1'])
  })
  test('ignores it on the server', async () => {
    expect(await rules({ 'app/api/x/route.ts': use })).toEqual([])
  })
})

test('a full secret never appears in the report', async () => {
  const names = ['FAKE_STRIPE_LIVE', 'FAKE_OPENAI', 'FAKE_AWS', 'FAKE_PRIVATE_KEY']
  const root = await project({
    'a.ts': names.map((n, i) => `const k${i} = "{{${n}}}"`).join('\n'),
    '.env': 'NEXT_PUBLIC_STRIPE_SECRET_KEY={{FAKE_STRIPE_LIVE}}\nDB_PASS=hunter2hunter2',
  }, { git: true })
  const out = JSON.stringify(await scan(root, { offline: true, only: ['secrets'] }))
  expect(out).toContain('sk_live_...9f2c')
  for (const n of names) expect(out).not.toContain(JSON.stringify(expandFakes(`{{${n}}}`)).slice(1, -1))
  expect(out).not.toContain('hunter2')
})
