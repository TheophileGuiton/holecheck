import { describe, expect, test } from 'vitest'
import { checkAccess } from '../src/checks/access.ts'
import { loadProject } from '../src/files.ts'
import { project } from './helpers.ts'

const check = async (files: Record<string, string>) => {
  const { project: p } = await loadProject(await project(files))
  const { findings } = await checkAccess(p)
  expect(findings.every((f) => f.needsReview)).toBe(true)
  return findings
}
const rules = async (files: Record<string, string>) =>
  (await check(files)).map((f) => `${f.rule} ${f.severity} ${f.file}:${f.line}`)
const sql = (...migrations: string[]) =>
  rules(Object.fromEntries(migrations.map((m, i) => [`supabase/migrations/00${i + 1}.sql`, m])))

describe('table-without-rls', () => {
  const hit = ['table-without-rls critical supabase/migrations/001.sql:2']
  test.each([
    '\ncreate table profiles (id uuid);',
    '\nCREATE TABLE IF NOT EXISTS public.profiles (id uuid);',
    '\ncreate table "public"."profiles" (id uuid);',
    '\ncreate table profiles (id uuid);\n-- alter table profiles enable row level security;',
    '\ncreate table profiles (id uuid);\nalter table profiles enable row level security;\nalter table profiles disable row level security;',
  ])('catches %j', async (text) => { expect(await sql(text)).toEqual(hit) })

  test.each<[string, string[]]>([
    ['RLS in a later migration', ['create table profiles (id uuid);', 'ALTER TABLE "public"."profiles" ENABLE ROW LEVEL SECURITY;']],
    ['forced on an only-table', ['create table p (id int); alter table only p enable row level security;']],
    ['dropped table', ['create table profiles (id uuid);', 'drop table if exists profiles cascade;']],
    ['non-public schema', ['create table private.profiles (id uuid);']],
    ['commented-out table', ['/* create table profiles (id uuid); */']],
  ])('ignores %s', async (_, migrations) => { expect(await sql(...migrations)).toEqual([]) })

  test('ignores SQL outside Supabase', async () => {
    expect(await rules({ 'prisma/migrations/1/migration.sql': 'create table profiles (id int);' })).toEqual([])
  })
})

describe('policy-always-true', () => {
  const policy = (rest: string) => sql(`create table t (id int); alter table t enable row level security;\ncreate policy "Any one" on t ${rest};`)
  test.each([
    ['for all using (true)', 'high'], ['using ( TRUE )', 'high'],
    ['for insert with check (true)', 'high'], ['for select using (true)', 'medium'],
  ])('catches %s', async (rest, severity) => {
    expect(await policy(rest)).toEqual([`policy-always-true ${severity} supabase/migrations/001.sql:2`])
  })
  test.each(['for all using (auth.uid() = user_id)', 'for all to service_role using (true)'])('ignores %s', async (rest) => {
    expect(await policy(rest)).toEqual([])
  })
  test('ignores a policy that is later dropped', async () => {
    expect(await sql('create policy "Any one" on t using (true);', 'drop policy if exists "Any one" on public.t;')).toEqual([])
  })
})

describe('route-without-auth', () => {
  const path = 'app/api/orders/route.ts'
  test.each([
    ['export async function DELETE() { await db.del() }', 'high'],
    ['export const POST = async () => { await db.add() }', 'high'],
    ['export async function GET() { return db.all() }', 'medium'],
  ])('catches %s', async (text, severity) => {
    expect((await check({ [path]: text }))).toMatchObject([{ rule: 'route-without-auth', severity }])
  })
  test('follows a handler exported under several names', async () => {
    expect((await check({ [path]: 'async function handler() {}\nexport { handler as GET, handler as POST }' })).map((f) => f.severity)).toEqual(['medium', 'high'])
  })
  test('catches pages/api handlers', async () => {
    expect(await rules({ 'src/pages/api/x.ts': 'export default function handler() {}' })).toEqual(['route-without-auth high src/pages/api/x.ts:1'])
  })
  test('catches one open method beside a protected one', async () => {
    const [f, ...rest] = await check({ [path]: 'export async function GET() { await auth() }\nexport async function DELETE() { await db.del() }' })
    expect(rest).toEqual([])
    expect(f).toMatchObject({ severity: 'high', line: 2, evidence: 'DELETE has no visible login check' })
  })
  test.each([
    'await auth()', 'await getServerSession(opts)', 'await supabase.auth.getUser()', 'await currentUser()',
    'verifyToken(t)', 'await auth.protect()', 'await requireAdmin()',
  ])('ignores a route calling %s', async (call) => {
    expect(await rules({ [path]: `export async function DELETE() { ${call}; await db.del() }` })).toEqual([])
  })
  test('ignores routes protected by a wrapper or a local helper', async () => {
    expect(await rules({ [path]: 'export const POST = withAuth(async () => {})' })).toEqual([])
    expect(await rules({ [path]: 'async function guard() { if (!(await auth())) throw 1 }\nexport async function POST() { await guard() }' })).toEqual([])
  })
  test('does not mistake a data function for a login check', async () => {
    expect(await rules({ [path]: 'export async function POST() { await getUserOrders() }' })).toHaveLength(1)
  })
  test('leaves webhooks to the webhook rule and login handlers alone', async () => {
    expect(await rules({ 'app/api/webhooks/stripe/route.ts': 'export async function POST() {}' })).toEqual([])
    expect(await rules({ 'app/api/auth/[...nextauth]/route.ts': 'const handler = NextAuth({})\nexport { handler as GET, handler as POST }' })).toEqual([])
  })
  test('mentions middleware for the reviewer', async () => {
    const [f] = await check({ [path]: 'export async function DELETE() {}', 'src/middleware.ts': 'export function middleware() {}' })
    expect(f!.evidence).toContain('(middleware present)')
  })
})

describe('action-without-auth', () => {
  test('catches exported functions in a use server file', async () => {
    expect(await rules({ 'app/actions.ts': "'use server'\nexport async function removeUser(id: string) { await db.del(id) }\nexport const edit = async () => {}\nfunction helper() {}" }))
      .toEqual(['action-without-auth high app/actions.ts:2', 'action-without-auth high app/actions.ts:3'])
  })
  test('catches inline actions', async () => {
    expect(await rules({ 'app/page.tsx': "export default function P() {\n  async function save() { 'use server'; await db.add() }\n  return <form action={save}/>\n}" }))
      .toEqual(['action-without-auth high app/page.tsx:2'])
  })
  test('ignores actions that check the login', async () => {
    expect(await rules({ 'app/actions.ts': "'use server'\nexport async function removeUser() { await auth(); await db.del() }" })).toEqual([])
  })
  test('ignores ordinary server code', async () => {
    expect(await rules({ 'lib/db.ts': 'export async function removeUser() {}' })).toEqual([])
  })
})
