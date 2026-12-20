import { describe, expect, it } from 'vitest'
import { scan } from '../src/scan.ts'
import { project } from './helpers.ts'

const rules = async (files: Record<string, string> | string) => {
  const root = await project(typeof files === 'string' ? { 'src/server.ts': files } : files)
  const report = await scan(root, { offline: true, only: ['secrets', 'access', 'input', 'settings'] })
  expect(report.skipped.filter((s) => /too complex|check failed/.test(s.reason))).toEqual([])
  return report.findings
}
const has = async (rule: string, files: Record<string, string> | string) => (await rules(files)).some((f) => f.rule === rule)

/** rule, what it is, vulnerable code, safe look-alike */
const CASES: [string, string, Record<string, string> | string, Record<string, string> | string][] = [
  ['signing-key-in-code', 'fallback', `const JWT_SECRET = process.env.JWT_SECRET || 'shop-dev-key-1'`, `const JWT_SECRET = process.env.JWT_SECRET || ''`],
  ['signing-key-in-code', 'nullish inside a call', `const k = new TextEncoder().encode(process.env.SESSION_SECRET ?? 'change-me-please')`, `const k = new TextEncoder().encode(process.env.SESSION_SECRET ?? randomBytes(32).toString('hex'))`],
  ['signing-key-in-code', 'config default', `const s = config.get<string>('JWT_SECRET', 'dev-only')`, `const s = config.get<string>('APP_NAME', 'dev-only')`],
  ['signing-key-in-code', 'passed to sign', `import jwt from 'jsonwebtoken'\njwt.sign({ id }, 'hunter22', { expiresIn: '1h' })`, `import jwt from 'jsonwebtoken'\njwt.sign({ id }, key, { expiresIn: '1h' })`],
  ['signing-key-in-code', 'cookie session option', `app.use(session({ secret: 'keyboard cat' }))`, `app.use(session({ secret: process.env.S }))`],
  ['secret-in-code', 'password by name', `const client = new Client({ host: 'h', password: 'Tr0ub4dor' })`, `const schema = { password: 'string', label: { password: 'Your password' } }`],
  ['secret-in-code', 'api key fallback', `const ledgerKey = process.env.LEDGER_API_KEY || 'lk_9f3a2c7d4e1b8f60'`, `const ledgerUrl = process.env.LEDGER_URL || 'https://ledger.dev'`],

  ['file-from-user-path', 'read', `import fs from 'fs'\napp.get('/f', (req, res) => { res.send(fs.readFileSync(path.join(DIR, req.query.name))) })`, `import fs from 'fs'\napp.get('/f', (req, res) => { res.send(fs.readFileSync(path.join(DIR, path.basename(req.query.name)))) })`],
  ['file-from-user-path', 'through a helper in another file', {
    'src/store.ts': `import { writeFile } from 'fs/promises'\nexport async function saveNote(label: string, note: string) { const p = path.join(DIR, label + '.txt'); await writeFile(p, note) }`,
    'src/route.ts': `import { saveNote } from './store'\napp.post('/n', async (req, res) => { const { label } = req.body; await saveNote(label, 'x') })`,
  }, {
    'src/store.ts': `import { writeFile } from 'fs/promises'\nexport async function saveNote(label: string, note: string) { const p = path.join(DIR, label + '.txt'); await writeFile(p, note) }`,
    'src/route.ts': `import { saveNote } from './store'\napp.post('/n', async (req, res) => { await saveNote('daily', req.body.note) })`,
  }],
  ['open-redirect', 'express', `app.get('/go', (req, res) => res.redirect(req.query.next))`, `app.get('/go', (req, res) => res.redirect('/item/' + req.query.id))`],
  ['open-redirect', 'remix', `export async function action({ request }) { const form = await request.formData(); throw redirect(String(form.get('to'))) }`, `export async function action({ request }) { const form = await request.formData(); throw redirect(\`/cases/\${form.get('to')}\`) }`],
  ['open-redirect', 'nest', `class C { @Post() go(@Body() dto: Dto, @Res() res: Response) { return res.redirect(dto.destination) } }`, `class C { @Post() go(@Body() dto: Dto, @Res() res: Response) { return res.redirect(this.home) } }`],
  ['nosql-from-visitor', 'login', `app.post('/l', async (req, res) => { await User.findOne({ name: req.body.name, pass: req.body.pass }) })`, `app.post('/l', async (req, res) => { await User.findOne({ name: String(req.body.name) }) })`],
  ['xml-external-entities', 'libxml', `const doc = libxml.parseXml(body, { noent: true })`, `const doc = libxml.parseXml(body, { noent: false })`],
  ['mass-assignment', 'whole body', `app.put('/me', async (req, res) => { await prisma.user.update({ where: { id }, data: req.body }) })`, `app.put('/me', async (req, res) => { await prisma.user.update({ where: { id }, data: { name: req.body.name } }) })`],
  ['mass-assignment', 'spread', `export async function PATCH(request) { const body = await request.json(); await db.update(users).set({ ...body, at: now }) }`, `export async function PATCH(request) { const body = schema.parse(await request.json()); await db.update(users).set({ name: body.name }) }`],
  ['dynamic-code', 'template from a visitor', `app.post('/t', (req, res) => res.send(ejs.render(req.body.tpl, {})))`, `app.post('/t', (req, res) => res.send(ejs.render('<b><%= n %></b>', { n: req.body.n })))`],
  ['raw-html', 'sent page', `app.get('/h', (req, res) => res.send(\`<h1>\${req.query.q}</h1>\`))`, `app.get('/h', (req, res) => res.send(\`<h1>\${escapeHtml(req.query.q)}</h1>\`))`],
  ['raw-html', 'innerHTML', `el.innerHTML = '<b>' + comment.text + '</b>'`, `el.innerHTML = '<b>hello</b>'`],
  ['raw-html', 'vue', { 'src/main.js': '1', 'src/A.vue': `<template><div v-html="note.body" /></template>` }, { 'src/main.js': '1', 'src/A.vue': `<template><div v-html="sanitize(note.body)" /></template>` }],
  ['raw-html', 'ejs', { 'src/main.js': '1', 'views/a.ejs': `<p><%- user.bio %></p>` }, { 'src/main.js': '1', 'views/a.ejs': `<%- include('header') %><p><%= user.bio %></p>` }],

  ['cookie-without-secure', 'missing', `res.cookie('session', id, { httpOnly: true })`, `res.cookie('session', id, { httpOnly: true, secure: process.env.NODE_ENV === 'production' })`],
  ['cookie-readable-by-scripts', 'missing', `res.cookies.set('sessionId', id, { secure: true })`, `res.cookies.set('theme', 'dark', { secure: true })`],
  ['cookie-without-secure', 'shared options', `const opts = { httpOnly: true }\nreply.setCookie('sid', id, opts)`, `const opts = { httpOnly: true, secure: true }\nreply.setCookie('sid', id, { ...opts, path: '/' })`],
  ['cookie-readable-by-scripts', 'header text', `res.headers.append('Set-Cookie', \`portal_session=\${id}; Path=/\`)`, `res.headers.append('Set-Cookie', \`portal_session=\${id}; Path=/; HttpOnly; Secure\`)`],
  ['token-never-expires', 'sign', `jwt.sign({ id }, SECRET)`, `jwt.sign({ id }, SECRET, { expiresIn: '1h' })`],
  ['token-never-expires', 'ignored', `jwt.verify(t, SECRET, { ignoreExpiration: true })`, `jwt.verify(t, SECRET, { ignoreExpiration: false })`],
  ['weak-password-hash', 'fast hash', `const passwordHash = crypto.createHash('sha256').update(password).digest('hex')`, `const etag = crypto.createHash('sha256').update(content).digest('hex')`],
  ['weak-password-hash', 'too few rounds', `await bcrypt.hash(password, 4)`, `await bcrypt.hash(password, 12)`],
  ['predictable-token', 'random', `const resetToken = Math.random().toString(36).slice(2)`, `const color = Math.random() > 0.5 ? 'red' : 'blue'`],
  ['login-without-limit', 'express', `app.post('/login', async (req, res) => { const u = await find(req.body.email); if (await bcrypt.compare(req.body.password, u.hash)) res.json(u.id) })`, `app.post('/login', loginLimiter, async (req, res) => { const u = await find(req.body.email); if (await bcrypt.compare(req.body.password, u.hash)) res.json(u.id) })`],
  ['error-details-shown', 'message', `app.get('/x', async (req, res) => { try { await go() } catch (err) { res.status(500).json({ error: err.message }) } })`, `app.get('/x', async (req, res) => { try { await go() } catch (err) { log(err.message); res.status(500).json({ error: 'failed' }) } })`],
  ['error-details-shown', 'stack', `export function explain(e) { return { error: 'x', stack: e.stack } }`, `export function explain(e) { logger.error({ stack: e.stack }); return { error: 'x' } }`],
  ['secret-in-log', 'password', `console.log('login', email, password)`, `console.log('password changed for', userId)`],
  ['secret-in-log', 'whole headers', `logger.info('in', { headers: req.headers })`, `logger.info('in', { agent: req.headers['user-agent'] })`],
  ['sent-without-encryption', 'fetch', `await fetch(\`http://\${HOST}/sync?api_key=\${apiKey}\`)`, `await fetch(\`http://localhost:3000/sync?api_key=\${apiKey}\`)`],
  ['open-cors', 'any site with login', `app.use(cors({ origin: true, credentials: true }))`, `app.use(cors({ origin: 'https://shop.dev', credentials: true }))`],
  ['open-cors', 'echoed', `res.setHeader('Access-Control-Allow-Origin', req.headers.origin)`, `res.setHeader('Access-Control-Allow-Origin', SITE)`],
  ['encryption-check-off', 'agent', `new https.Agent({ rejectUnauthorized: false })`, `new https.Agent({ rejectUnauthorized: true })`],
  ['protective-header-off', 'helmet', `app.use(helmet({ frameguard: false }))`, `app.use(helmet())`],
  ['route-without-auth', 'express write', `import express from 'express'\nconst app = express()\napp.delete('/users/:id', async (req, res) => { await db.user.delete(req.params.id); res.end() })`, `import express from 'express'\nconst app = express()\napp.use(requireAuth)\napp.delete('/users/:id', async (req, res) => { await db.user.delete(req.params.id); res.end() })`],
]

describe('more JavaScript holes', () => {
  it.each(CASES)('%s: %s', async (rule, _, bad, good) => {
    expect(await has(rule, bad)).toBe(true)
    expect(await has(rule, good)).toBe(false)
  })

  it('never shows the text of a secret', async () => {
    const found = await rules(`const JWT_SECRET = process.env.JWT_SECRET || 'super-hidden-words'\nconsole.log(password, 'super-hidden-words')\nconst password = 'super-hidden-words'`)
    expect(found.length).toBeGreaterThan(1)
    expect(JSON.stringify(found)).not.toContain('hidden')
  })
})

describe('less noise', () => {
  it('leaves pages that manage webhooks behind a login alone', async () => {
    expect(await has('unsigned-webhook', `router.post('/webhooks/:id/redeliver', requireRole('admin'), redeliver)`)).toBe(false)
    expect(await has('unsigned-webhook', `app.post('/webhooks', { preHandler: [app.authenticate] }, async (req, reply) => {})`)).toBe(false)
    expect(await has('unsigned-webhook', `this.api.post('webhooks', data).subscribe({})`)).toBe(false)
    expect(await has('unsigned-webhook', `app.post('/webhooks/stripe', async (req, res) => { await pay(req.body) })`)).toBe(true)
  })
  it('expects no login on login pages, and accepts code that turns people away', async () => {
    const actions = (body: string) => ({ 'src/actions.ts': `'use server'\n${body}` })
    expect(await has('action-without-auth', actions('export async function registerAction(f) { await db.add(f) }'))).toBe(false)
    expect(await has('action-without-auth', actions('export async function requestPasswordReset(f) { await db.add(f) }'))).toBe(false)
    expect(await has('action-without-auth', actions('export async function removeOrder(f) { await db.del(f) }'))).toBe(true)
    const route = (body: string) => ({ 'app/api/feed/route.ts': `export async function POST(req) { ${body} }` })
    expect(await has('route-without-auth', route(`if (!known(req.headers.get('x-key'))) return Response.json({}, { status: 401 }); await db.del()`))).toBe(false)
    expect(await has('route-without-auth', route('await db.del()'))).toBe(true)
  })
})

describe('noise seen in real projects', () => {
  it('skips copies of other people’s libraries, and says so', async () => {
    const root = await project({
      'src/a.js': '1',
      'public/plugins/calendar/calendar.js': `/*!\n * Calendar v3.2.1\n * Copyright 2019 Someone\n */\nel.innerHTML = range`,
      'bower_components/d/d.js': 'el.innerHTML = range',
      'public/js/app.js': 'el.innerHTML = range',
    })
    const report = await scan(root, { offline: true })
    expect(report.findings.filter((f) => f.rule === 'raw-html').map((f) => f.file)).toEqual(['public/js/app.js'])
    expect(report.skipped.some((s) => /third-party/.test(s.reason))).toBe(true)
  })
  it('reports the same error habit once per file, with the number of places', async () => {
    const one = `app.get('/x', async (req, res) => { try { await go() } catch (err) { res.status(500).json({ error: err.message }) } })\n`
    const found = (await rules(one.repeat(5))).filter((f) => f.rule === 'error-details-shown')
    expect(found).toHaveLength(1)
    expect(found[0]!.evidence).toContain('4 more')
  })
  it('accepts messages written for visitors', async () => {
    expect(await has('error-details-shown', `app.get('/x', async (req, res) => { try { await go() } catch (err) { if (err instanceof NotAllowed) return res.status(403).json({ error: err.message }); throw err } })`)).toBe(false)
  })
  it('ignores browser code that calls the login address', async () => {
    expect(await has('login-without-limit', `export const login = (email, password) => api.post('/auth/login', { email, password })`)).toBe(false)
  })
  it('ignores services and in-memory lists in database checks', async () => {
    expect(await has('nosql-from-visitor', `class C { @Get(':id') one(@Param('id') id: string) { return this.users.findOne(id, 1) } }`)).toBe(false)
    expect(await has('mass-assignment', `app.post('/x', (req, res) => { const body = req.body; codes.set(body, 1); this.teamService.update(1, body) })`)).toBe(false)
  })
  it('ignores names of storage keys', async () => {
    expect(await has('signing-key-in-code', `const TOKEN_KEY = 'crm_token'`)).toBe(false)
    expect(await has('secret-in-code', `const EXPANDO_KEY = '$chartjs'\nconst DATA_KEY = 'lte.controlsidebar'`)).toBe(false)
  })
})

describe('false alarms that would annoy a team', () => {
  const inRoute = (body: string) => `import fs from 'fs'\napp.post('/x', async (req, res) => { ${body} })`
  it.each<[string, string, string, string]>([
    ['open-cors', 'origin on a list',
      inRoute(`const origin = req.headers.origin; if (origin && ALLOWED.has(origin)) { res.setHeader('Access-Control-Allow-Origin', origin); res.setHeader('Access-Control-Allow-Credentials', 'true') }`),
      inRoute(`const origin = req.headers.origin; if (origin) { res.setHeader('Access-Control-Allow-Origin', origin); res.setHeader('Access-Control-Allow-Credentials', 'true') }`)],
    ['cookie-without-secure', 'a cookie being deleted',
      inRoute(`res.setHeader('Set-Cookie', 'app_session=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT')`),
      inRoute(`res.setHeader('Set-Cookie', 'app_session=' + id + '; Path=/')`)],
    ['cookie-without-secure', 'a cookie set to last zero seconds',
      inRoute(`res.cookie('sid', '', { maxAge: 0 }); cookies().set('sid', gone, { maxAge: 0 })`),
      inRoute(`res.cookie('sid', id, { maxAge: 900 })`)],
    ['file-from-user-path', 'a path the upload library picked',
      inRoute(`fs.createReadStream(req.file.path)`),
      inRoute(`fs.createReadStream(req.body.path)`)],
    ['file-from-user-path', 'a name cleaned one line earlier',
      inRoute(`const safe = path.basename(req.file.originalname); fs.writeFileSync(path.join(DIR, safe), data)`),
      inRoute(`const name = req.file.originalname; fs.writeFileSync(path.join(DIR, name), data)`)],
    ['login-without-limit', 'a reset only an admin can do',
      `app.post('/:id/reset-password', { preHandler: [app.requireRole(Role.ADMIN)] }, async (req) => { await reset(req.params.id) })`,
      `app.post('/reset-password', { schema }, async (req) => { await reset(req.body.token) })`],
    ['signing-key-in-code', 'the name of a cookie',
      `class A { private readonly welcomeBannerStatusCookieKey = 'welcomebanner_status' }`,
      `class A { private readonly sessionCookieSecret = 'welcomebanner_status' }`],
    ['signing-key-in-code', 'sample data',
      `const x = 1`, `const COOKIE_KEY = process.env.COOKIE_KEY || 'welcome-cookie-key'`],
    ['error-details-shown', 'a message sent with a 4xx answer',
      inRoute(`try { await go() } catch (err) { return res.status(400).json({ error: err.message }) }`),
      inRoute(`try { await go() } catch (err) { return res.status(500).json({ error: err.message }) }`)],
    ['secret-in-code', 'the start value of a form',
      `const [form, setForm] = useState({ email: '', password: 'Password123!' }); setForm({ email: '', password: 'Password123!' })`,
      `await db.user.create({ data: { email, password: 'Password123!' } })`],
    ['signing-key-in-code', 'words for an empty setting',
      `const sessionSecret = process.env.SESSION_SECRET || 'Not set'`, `const sessionSecret = process.env.SESSION_SECRET || 'change me'`],
    ['cookie-without-secure', 'a remembered preference',
      inRoute(`res.cookie('unitPreference', u); res.cookie('branch_workspace_state', s)`), inRoute(`res.cookie('kiosk_session', s)`)],
    ['file-from-user-path', 'a name with every other character replaced',
      inRoute(`const n = req.body.name.replace(/[^a-zA-Z0-9_.-]/g, '_'); fs.writeFileSync(path.join(DIR, n), data)`),
      inRoute(`const n = req.body.name.replace(/[^a-zA-Z0-9_./-]/g, '_'); fs.writeFileSync(path.join(DIR, n), data)`)],
    ['file-from-user-path', 'a range that quietly includes the slash',
      inRoute(`const n = req.body.name.replace(/[^\\w. -]+/g, ''); fs.writeFileSync(path.join(DIR, n), data)`),
      inRoute(`const n = req.body.name.replace(/[^ -z]/g, ''); fs.writeFileSync(path.join(DIR, n), data)`)],
    ['file-from-user-path', 'a name checked for slashes',
      inRoute(`const n = req.params.n; if (!n.includes('/')) { res.sendFile(path.resolve('keys/', n)) }`),
      inRoute(`const n = req.params.n; if (n.includes('/')) { res.sendFile(path.resolve('keys/', n)) }`)],
    ['secret-in-code', 'a storage name', `const USER_KEY = 'crm_user'`, `const USER_PASSWORD = 'crm_user1'`],
  ])('%s: %s', async (rule, _, fine, wrong) => {
    expect(await has(rule, fine)).toBe(false)
    expect(await has(rule, wrong)).toBe(true)
  })
  it('a login check inside an imported handler', async () => {
    const route = `import { attach } from '@/lib/materials'\nexport async function POST(request: Request) { return attach(request) }`
    const app = (lib: string) => ({ 'src/app/api/materials/route.ts': route, 'src/lib/materials.ts': lib })
    expect(await has('route-without-auth', app(`export async function attach(r: Request) { const s = await getSession(); return save(s, r) }`))).toBe(false)
    expect(await has('route-without-auth', app(`export async function attach(r: Request) { return save(r) }`))).toBe(true)
    // A function of the same name somewhere else says nothing about this one.
    expect(await has('route-without-auth', { ...app(`export async function attach(r: Request) { return save(r) }`), 'src/other/mail.ts': `export async function attach() { await getSession() }` })).toBe(true)
  })
  it('a renamed or default import of a checked handler', async () => {
    const lib = { 'src/lib/m.ts': `export async function attach() { await getSession() }\nexport default async function main() { await getSession() }` }
    expect(await has('route-without-auth', { ...lib, 'src/app/api/a/route.ts': `import { attach as go } from '../../../lib/m'\nexport async function POST() { return go() }` })).toBe(false)
    expect(await has('route-without-auth', { ...lib, 'src/app/api/a/route.ts': `import run from '../../../lib/m.js'\nexport async function POST() { return run() }` })).toBe(false)
  })
  it('libraries copied into the app, whatever their comment style', async () => {
    const code = `\nfunction f(el, x) { el.innerHTML = x }`
    expect(await has('raw-html', { 'a.js': '1', 'public/plugins/canvas.js': `// Copyright 2006 Google Inc.\n//\n// Licensed under the Apache License${code}` })).toBe(false)
    expect(await has('raw-html', { 'a.js': '1', 'public/app.js': `// Shows the cart${code}` })).toBe(true)
    expect(await has('raw-html', { 'a.js': '1', 'public/app.js': `// Shows the cart\nconst API = '/v1.2.3/license'${code}` })).toBe(true)
  })
  it('the slot for the page inside a layout', async () => {
    expect(await has('raw-html', { 'a.js': '1', 'views/layout.ejs': '<%- body %>' })).toBe(false)
    expect(await has('raw-html', { 'a.js': '1', 'views/post.ejs': '<%- body %>' })).toBe(true)
  })
  it('a stack trace or a whole error still counts in a 4xx answer', async () => {
    const answer = (line: string) => inRoute(`try { await go() } catch (err) { ${line} }`)
    expect(await has('error-details-shown', answer(`return res.status(400).json({ error: err.message, stack: err.stack })`))).toBe(true)
    expect(await has('error-details-shown', answer(`return NextResponse.json({ stack: err.stack }, { status: 400 })`))).toBe(true)
    expect(await has('error-details-shown', answer(`res.status(400).send(err)`))).toBe(true)
  })
  it('signing keys in seed scripts are sample data', async () => {
    expect(await has('signing-key-in-code', { 'prisma/seed.ts': `hooks.push({ secret: 'whsec_test_123' })` })).toBe(false)
  })
  it('reads != in a Pug script as "is not"', async () => {
    const pug = (line: string) => ({ 'a.js': '1', 'views/a.pug': `script.\n  ${line}\n` })
    expect(await has('raw-html', pug('if (parts.length != 2) {'))).toBe(false)
    expect(await has('raw-html', { 'a.js': '1', 'views/a.pug': 'div!= comment\np !{comment}\n' })).toBe(true)
  })
})
