import { execFileSync } from 'node:child_process'
import { copyFile, mkdir } from 'node:fs/promises'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { makePackagesCheck } from '../src/checks/packages.ts'
import { loadProject } from '../src/files.ts'
import { readLockfile } from '../src/lockfiles.ts'
import { scan } from '../src/scan.ts'
import { project } from './helpers.ts'

const run = async (files: Record<string, string>) => scan(await project(files), { offline: true })
/** Rules found in one Python file, sorted. */
const rules = async (text: string, path = 'app.py', more: Record<string, string> = {}) =>
  (await run({ [path]: text, ...more })).findings.map((f) => f.rule).sort()

const FLASK = 'import os, subprocess, requests\nfrom flask import Flask, request, session, abort\napp = Flask(__name__)\n'
const FAST = 'import httpx\nfrom fastapi import FastAPI, APIRouter, Depends, HTTPException, Request, UploadFile\napp = FastAPI()\n'
/** A Flask route with a login check, so only the input rules can fire. */
const inFlask = (body: string) => `${FLASK}@app.route("/x")\n@login_required\ndef x(name):\n${body.split('\n').map((l) => `    ${l}`).join('\n')}\n`

describe('python: reading the project', () => {
  test('python is read, and virtual environments are not', async () => {
    const root = await project({
      'app.py': 'x = 1\n', 'venv/lib/a.py': 'eval(x)\n', 'myenv/pyvenv.cfg': 'home = /usr\n', 'myenv/lib/b.py': 'eval(x)\n', '__pycache__/c.py': 'x = 1\n',
    })
    expect((await loadProject(root)).project.files.map((f) => f.path)).toEqual(['app.py'])
  })
  test('an installed copy of the built scanner is left out without a note', async () => {
    const built = join(import.meta.dirname, '../skills/check-app-security/scripts/scan.mjs')
    const root = await project({ 'app.py': 'x = 1\n' })
    await mkdir(join(root, '.claude/skills/x'), { recursive: true })
    await copyFile(built, join(root, '.claude/skills/x/scan.mjs'))
    const r = JSON.parse(execFileSync('node', [built, root, '--offline'], { encoding: 'utf8' }))
    expect(JSON.stringify(r.skipped)).not.toContain('scan.mjs')
  })
  test('code in languages it cannot read is reported', async () => {
    const r = await run({ 'index.js': 'let a = 1', 'main.go': 'package main', 'a.rb': 'x', 'b.rb': 'y' })
    expect(r.skipped).toContainEqual({ what: '1 .go and 2 .rb file(s)', reason: "this scanner can't read this kind of code" })
  })
  test('a python-only project runs the input and access checks', async () => {
    expect((await run({ 'app.py': 'x = 1\n' })).checked).toEqual(['secrets', 'access', 'input', 'settings'])
  })
  test('a file with broken syntax is reported, and the rest of it still checked', async () => {
    const r = await run({ 'app.py': 'def f(:\n  pass\n\ndef g(x):\n    return eval(x)\n' })
    expect(r.skipped).toContainEqual({ what: 'app.py', reason: 'parts of it could not be parsed' })
    expect(r.findings.map((f) => f.rule)).toEqual(['dynamic-code'])
  })
})

describe('python: secrets', () => {
  test('key-shaped values', async () => {
    const r = await run({ 'pay.py': 'import stripe\nstripe.api_key = "{{FAKE_STRIPE_LIVE}}"\n' })
    expect(r.findings).toMatchObject([{ rule: 'secret-in-code', severity: 'critical', line: 2 }])
    expect(JSON.stringify(r)).not.toContain('Zk3Qw9')
  })
  test('a database address with a driver name', async () => {
    expect(await rules('URL = "postgresql+asyncpg://admin:Sup3rSecretPw99@db.abc.supabase.co/x"\n')).toEqual(['secret-in-code'])
  })
  test.each([
    ['SECRET_KEY = "django-insecure-4f9sk2"'], ['app.secret_key = "supersecret"'], ['app.config["SECRET_KEY"] = "changeme"'],
    ['JWT_SECRET = os.getenv("JWT_SECRET", "dev")'], ['s = os.environ.get("SECRET_KEY") or "fallback1"'],
    ['db_password = "hunter2hunter2"'], ['class S(BaseSettings):\n    jwt_secret: str = "mysecretvalue"'], ['app.config.update(SECRET_KEY="abcdefgh")'],
  ])('a secret by name: %s', async (code) => {
    const r = await run({ 'app.py': `import os\n${code}\n` })
    expect(r.findings.map((f) => f.rule)).toEqual(['secret-in-code'])
    expect(JSON.stringify(r)).not.toMatch(/insecure-4f|supersecret|changeme|hunter2|mysecretvalue|fallback1/)
  })
  test.each([
    ['SECRET_KEY = os.environ["SECRET_KEY"]'], ['API_KEY = "your-api-key-here"'], ['password = ""'], ['PASSWORD_FIELD = "password"'],
    ['SECRET_KEY = os.getenv("SECRET_KEY", "")'], ['token_url = "/token"'], ['API_KEY_HEADER = "X-API-Key"'], ['api_key = "OPENAI_API_KEY"'],
  ])('not a secret: %s', async (code) => {
    expect(await rules(`import os\n${code}\n`)).toEqual([])
  })
  test('a fallback is reported once', async () => {
    expect(await rules('import os\nclass C:\n    SECRET_KEY = os.environ.get("SECRET_KEY") or "you-will-never-guess"\n')).toEqual(['secret-in-code'])
  })
  test('test files may hold made-up passwords', async () => {
    expect(await rules('password = "hunter2hunter2"\n', 'tests/test_login.py')).toEqual([])
  })
})

describe('python: unsafe input', () => {
  test.each([
    ['cur.execute(f"select * from users where name = \'{name}\'")', 'sql-from-string'],
    ['cur.execute("select * from users where name = \'%s\'" % name)', 'sql-from-string'],
    ['cur.execute("select * from users where name = \'{}\'".format(name))', 'sql-from-string'],
    ['q = "select * from users where name = " + name\ncur.execute(q)', 'sql-from-string'],
    ['q = "select * from users"\nif name:\n    q += f" where n = \'{name}\'"\ndb.session.execute(text(q))', 'sql-from-string'],
    ['parts = ["delete from users"]\nparts.append(f"where id = {name}")\ncur.execute(" ".join(parts))', 'sql-from-string'],
    ['User.objects.raw(f"select * from users where id = {name}")', 'sql-from-string'],
    ['os.system("convert " + name)', 'shell-with-variable'],
    ['subprocess.run(f"ls {name}", shell=True)', 'shell-with-variable'],
    ['subprocess.run(["bash", "-c", name])', 'shell-with-variable'],
    ['return str(eval(name))', 'dynamic-code'],
    ['exec(name)', 'dynamic-code'],
    ['ImageMath.eval(name, img=img)', 'dynamic-code'],
    ['return render_template_string("<h1>" + name + "</h1>")', 'dynamic-code'],
    ['return requests.get(request.args["url"]).text', 'request-to-user-url'],
    ['data = request.get_json()\nurl = data.get("url")\nreturn requests.get(url, timeout=5).text', 'request-to-user-url'],
    ['with requests.Session() as s:\n    s.post(url=request.form["u"])', 'request-to-user-url'],
    ['return send_file(os.path.join("files", name))', 'file-from-user-path'],
    ['f = request.files["f"]\nf.save("uploads/" + f.filename)', 'file-from-user-path'],
    ['return open(f"docs/{name}").read()', 'file-from-user-path'],
    ['return pickle.loads(request.data)', 'unsafe-load'],
    ['return yaml.load(request.data, Loader=yaml.Loader)', 'unsafe-load'],
    ['return Markup(name)', 'raw-html'],
    ['return f"<h1>Hello {name}</h1>"', 'raw-html'],
  ])('flags %s', async (body, rule) => {
    expect(await rules(inFlask(`import pickle, yaml\n${body}`))).toEqual([rule])
  })
  test.each([
    ['cur.execute("select * from users where name = %s", (name,))'],
    ['cur.execute("select * from users where id = %d" % int(name))'],
    ['marks = ", ".join("?" for _ in name)\ncur.execute(f"select * from users where id in ({marks})", name)'],
    ['marks = ",".join(["?"] * len(name))\ncur.execute(f"select * from users where id in ({marks})", name)'],
    ['w = []\nif name:\n    w.append("name = ?")\ncur.execute("select * from users where " + " and ".join(w), [name])'],
    ['S = {"new": "id desc", "old": "id"}\ncur.execute(f"select * from users order by {S.get(name, \'id\')}")'],
    ['for t in ("users", "orders"):\n    cur.execute(f"delete from {t}")'],
    ['cur.execute(sql.SQL("select * from {}").format(sql.Identifier(name)))'],
    ['db.execute(select(User).where(User.name == name))'],
    ['subprocess.run(["convert", name])'],
    ['subprocess.run("ls -la", shell=True)'],
    ['subprocess.run("ls " + shlex.quote(name), shell=True)'],
    ['model.eval(name)'],
    ['return requests.get(f"https://api.github.com/users/{name}").text'],
    ['BASE = "https://api.github.com"\nreturn requests.get(f"{BASE}/users/{name}").text'],
    ['return requests.get(API_URL, params={"q": name}).text'],
    ['return send_from_directory("files", name)'],
    ['return open("docs/" + secure_filename(name)).read()'],
    ['return pickle.load(open("model.pkl", "rb"))'],
    ['return yaml.safe_load(request.data)'],
    ['return yaml.load(request.data, Loader=yaml.SafeLoader)'],
    ['return f"<h1>Hello {escape(name)}</h1>"'],
    ['return render_template("x.html", name=name)'],
  ])('accepts %s', async (body) => {
    expect(await rules(inFlask(`import pickle, yaml, shlex\n${body}`))).toEqual([])
  })
  test('renamed imports are followed', async () => {
    expect(await rules('from subprocess import check_output as co\nimport os as o\ndef f(x):\n    co(x, shell=True)\n    o.system(x)\n')).toEqual(['shell-with-variable', 'shell-with-variable'])
  })
  test('a checked whole number in FastAPI is safe, but text is not', async () => {
    const route = (type: string) => `${FAST}@app.get("/x/{i}")\ndef x(i: ${type}, user=Depends(get_current_user)):\n    db.execute(f"select * from t where id = {i}")\n`
    expect(await rules(route('int'))).toEqual([])
    expect(await rules(route('str'))).toEqual(['sql-from-string'])
  })
  test('FastAPI body models and uploads are visitor input', async () => {
    expect(await rules(`${FAST}@app.post("/p")
async def p(body: Preview, file: UploadFile, user=Depends(get_current_user)):
    async with httpx.AsyncClient() as c:
        r = await c.get(body.url)
    with open(f"up/{file.filename}", "wb") as out:
        out.write(await file.read())
`)).toEqual(['file-from-user-path', 'request-to-user-url'])
  })
  test('a record looked up by id is not visitor text', async () => {
    expect(await rules(`${FAST}@app.get("/p/{i}")\nasync def p(i: str, user=Depends(get_current_user)):\n    feed = db.get(Feed, i)\n    return httpx.get(feed.url)\n`)).toEqual([])
  })
  test('debug mode', async () => {
    expect(await rules(`${FLASK}app.run(debug=True)\n`)).toEqual(['debug-mode'])
    expect(await rules('DEBUG = True\n', 'site/settings.py')).toEqual(['debug-mode'])
    expect(await rules(`${FLASK}app.run(debug=False)\n`)).toEqual([])
    expect(await rules('DEBUG = True\n', 'site/settings/dev.py')).toEqual([])
  })
  test('templates that switch off cleaning', async () => {
    const r = await run({ 'app.py': 'x = 1\n', 'templates/a.html': '<p>{{ bio|safe }}</p>\n<script>{{ d|tojson|safe }}</script>\n' })
    expect(r.findings).toMatchObject([{ rule: 'raw-html', file: 'templates/a.html', line: 1 }])
  })
  test('evidence never shows text from the code', async () => {
    const r = await run({ 'app.py': inFlask('cur.execute(f"select * from users where pw = \'hunter2\' and n = \'{name}\'")') })
    expect(r.findings[0]!.evidence).toBe('cur.execute(f"...{name}...")')
  })
})

describe('python: login checks', () => {
  const flask = (head: string, body: string) => `${FLASK}${head}\n    ${body}\n`
  test.each([
    ['flask', flask('@app.route("/orders", methods=["POST"])\ndef f():', 'db.save(request.json)'), 'high'],
    ['flask get', flask('@app.get("/orders")\ndef f():', 'return jsonify(all_orders())'), 'medium'],
    ['fastapi', `${FAST}@app.delete("/u/{i}")\ndef d(i: int, db: Session = Depends(get_db)):\n    db.delete(i)\n`, 'high'],
    ['fastapi db session', `${FAST}@app.delete("/u/{i}")\ndef d(i: int, s: Session = Depends(get_session)):\n    s.delete(i)\n`, 'high'],
    ['fastapi router', `${FAST}router = APIRouter(prefix="/a")\n@router.post("/u")\ndef d(b: Body):\n    save(b)\n`, 'high'],
    ['a comment is no check', flask('@app.route("/o", methods=["POST"])\ndef f():', 'save()  # TODO return 401, use current_user'), 'high'],
  ])('%s without one is flagged', async (_, code, severity) => {
    expect((await run({ 'app.py': code })).findings).toMatchObject([{ rule: 'route-without-auth', severity }])
  })
  test.each([
    ['decorator', flask('@app.route("/orders")\n@login_required\ndef f():', 'return load()')],
    ['dotted decorator', flask('@app.route("/orders")\n@auth.login_required(role="admin")\ndef f():', 'return load()')],
    ['session', flask('@app.route("/orders")\ndef f():', 'if "user_id" not in session: return redirect("/login")\n    return load()')],
    ['abort', flask('@app.route("/orders")\ndef f():', 'if request.headers.get("X-Key") != KEY: abort(401)\n    return load()')],
    ['helper', `${FLASK}def who():\n    if not session.get("user"): abort(401)\n@app.route("/orders")\ndef f():\n    who()\n    return load()\n`],
    ['depends', `${FAST}@app.get("/o")\ndef f(user: User = Depends(get_current_user)):\n    return load()\n`],
    ['annotated alias', `${FAST}Me = Annotated[User, Depends(get_current_user)]\n@app.get("/o")\ndef f(me: Me):\n    return load()\n`],
    ['dependency by behavior', `${FAST}def gate(r: Request):\n    if not ok(r): raise HTTPException(status_code=403)\n@app.get("/o", dependencies=[Depends(gate)])\ndef f():\n    return load()\n`],
    ['router', `${FAST}router = APIRouter(dependencies=[Depends(verify_token)])\n@router.get("/o")\ndef f():\n    return load()\n`],
    ['public pages', flask('@app.route("/login", methods=["POST"])\ndef f():', 'return sign_in(request.form)')],
    ['static page', flask('@app.route("/about")\ndef f():', 'return render_template("about.html")')],
  ])('accepts %s', async (_, code) => {
    expect((await rules(code)).filter((r) => r !== 'login-without-limit')).toEqual([])
  })
  test('a check added where the router is mounted counts', async () => {
    const r = await run({
      'app/main.py': `${FAST}from app.routers import users\nfrom app.auth import require_user\napp.include_router(users.router, dependencies=[Depends(require_user)])\n`,
      'app/routers/users.py': 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/o")\ndef f():\n    return load()\n',
      'app/routers/open.py': 'from fastapi import APIRouter\nrouter = APIRouter()\n@router.get("/p")\ndef f():\n    return load()\n',
    })
    expect(r.findings.map((f) => f.file)).toEqual(['app/routers/open.py'])
  })
  test('a login check above the route decorator does nothing', async () => {
    expect(await rules(`${FLASK}@login_required\n@app.get("/o")\ndef f():\n    return load()\n`)).toEqual(['route-without-auth'])
  })
  test('an app-wide hook is mentioned, not trusted', async () => {
    const r = await run({ 'app.py': `${FLASK}@app.before_request\ndef gate():\n    if not session.get("user"): abort(401)\n@app.get("/o")\ndef f():\n    return load()\n` })
    expect(r.findings[0]!.evidence).toBe('GET /o has no visible login check (app-wide check present)')
  })
  const django = (views: string, urls: string, settings = '') => ({ 'shop/views.py': views, 'shop/urls.py': `from . import views\nurlpatterns = [${urls}]\n`, 'site/settings.py': settings })
  test('django views reached from urls.py', async () => {
    const r = await run(django(
      'from django.contrib.auth.decorators import login_required\ndef orders(request):\n    return JsonResponse(list(Order.objects.values()), safe=False)\n@login_required\ndef mine(request):\n    return load()\ndef helper(request):\n    return load()\nclass Edit(UpdateView):\n    model = Order\nclass Safe(LoginRequiredMixin, UpdateView):\n    model = Order\ndef wrapped(request):\n    return load()\n',
      'path("o/", views.orders), path("m/", views.mine), path("e/", views.Edit.as_view()), path("s/", views.Safe.as_view()), path("w/", login_required(views.wrapped))'))
    expect(r.findings.map((f) => f.evidence)).toEqual(['view orders has no visible login check', 'view Edit has no visible login check'])
  })
  test('django rest framework follows its default permission', async () => {
    const views = 'class A(APIView):\n    def post(self, request):\n        save(request.data)\nclass B(ModelViewSet):\n    permission_classes = [AllowAny]\n    queryset = Order.objects.all()\nclass C(ModelViewSet):\n    permission_classes = [IsAuthenticated]\n'
    const urls = 'path("a/", views.A.as_view()), path("b/", views.B.as_view({})), path("c/", views.C.as_view({}))'
    const names = async (settings?: string) => (await run(django(views, urls, settings))).findings.map((f) => f.evidence.split(' ')[1])
    expect(await names()).toEqual(['A', 'B'])
    expect(await names('REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}\n')).toEqual(['B'])
  })
  test('tokens read without checking them', async () => {
    expect(await rules('import jwt\ndef f(t):\n    return jwt.decode(t, options={"verify_signature": False})\n')).toEqual(['unverified-token'])
    expect(await rules('import jwt\ndef f(t):\n    return jwt.decode(t, KEY, algorithms=["HS256"])\n')).toEqual([])
  })
  test('webhooks need a signature check, and checking a password is not one', async () => {
    const hook = (body: string) => `${FAST}def login(p):\n    verify_password(p)\n@app.post("/stripe/webhook")\nasync def hook(request: Request):\n    ${body}\n    mark_paid()\n`
    expect(await rules(hook('event = await request.json()'))).toEqual(['unsigned-webhook'])
    expect(await rules(hook('event = stripe.Webhook.construct_event(await request.body(), sig, KEY)'))).toEqual([])
    expect(await rules(hook('if not hmac.compare_digest(a, b): raise HTTPException(400)'))).toEqual([])
  })
})

describe('python: packages', () => {
  const read = (path: string, text: string) => readLockfile({ path, text }).map((d) => `${d.name}@${d.version}:${d.line}`)
  test('reads exact versions from each format', () => {
    expect(read('requirements.txt', '# c\nDjango==2.2.0 ; python_version > "3"\nuvicorn[standard]==0.11.0 \\\n  --hash=sha256:x\nrequests>=2\n-r base.txt\n')).toEqual(['django@2.2.0:2', 'uvicorn@0.11.0:3'])
    expect(read('poetry.lock', '[[package]]\nname = "Flask_Login"\nversion = "0.5.0"\n\n[[package]]\nname = "local"\nversion = "1.0"\n[package.source]\ntype = "directory"\n')).toEqual(['flask-login@0.5.0:2'])
    expect(read('uv.lock', 'version = 1\n[[package]]\nname = "me"\nversion = "0.1.0"\nsource = { virtual = "." }\n[[package]]\nname = "jinja2"\nversion = "2.10"\nsource = { registry = "https://pypi.org/simple" }\n')).toEqual(['jinja2@2.10:7'])
    expect(read('Pipfile.lock', '{\n"default": {\n"requests": {"version": "==2.19.0"}}, "develop": {}}')).toEqual(['requests@2.19.0:3'])
  })
  test('asks for PyPI, drops duplicate records and commit ids', async () => {
    const asked: any[] = []
    const fake = (async (url: string, init?: any) => {
      if (init?.body) {
        asked.push(...JSON.parse(init.body).queries)
        return Response.json({ results: [{ vulns: [{ id: 'GHSA-a' }, { id: 'PYSEC-1' }] }] })
      }
      const affected = [{ package: { name: 'Django', ecosystem: 'PyPI' }, ranges: [{ type: 'GIT', events: [{ fixed: '9abc' }] }, { type: 'ECOSYSTEM', events: [{ fixed: '2.2.28' }] }] }]
      return Response.json(url.endsWith('GHSA-a')
        ? { id: 'GHSA-a', summary: 'SQL injection', database_specific: { severity: 'CRITICAL' }, affected }
        : { id: 'PYSEC-1', aliases: ['GHSA-a'], affected })
    }) as typeof fetch
    const { project: p } = await loadProject(await project({ 'requirements.txt': 'Django==2.2.0\nflask\n' }))
    const r = await makePackagesCheck(fake)(p, { offline: false })
    expect(asked).toEqual([{ package: { name: 'django', ecosystem: 'PyPI' }, version: '2.2.0' }])
    expect(r.findings).toMatchObject([{ severity: 'critical', evidence: 'django 2.2.0: SQL injection (GHSA-a), fixed in 2.2.28' }])
    expect(r.skipped).toContainEqual({ what: 'requirements.txt', reason: '1 package(s) without an exact version: flask' })
  })
})

test('huge or self-referring python does not stall the scanner', async () => {
  const start = Date.now()
  const grow = Array.from({ length: 2000 }, () => '    q = q + q + name').join('\n')
  const many = Array.from({ length: 300 }, () => '    cur.execute(q)').join('\n')
  const r = await run({
    'a.py': `def f(name):\n    q = "select * from t"\n${grow}\n${many}\n`,
    'b.py': `x = ${'('.repeat(4000)}1${')'.repeat(4000)}\n`,
    'c.py': `x = (${'"a" +\n'.repeat(8000)}y)\neval(x)\n`,
  })
  expect(r.findings.some((f) => f.file === 'a.py')).toBe(true)
  expect(r.findings.some((f) => f.file === 'c.py')).toBe(true)
  expect(Date.now() - start).toBeLessThan(10_000)
}, 30_000)

describe('python: seen in a real project', () => {
  const migration = (columns: string) => `from alembic import op\n${columns}\ndef upgrade(cols):\n    sets = ", ".join(f"{c} = NULL" for c in COLUMNS)\n    op.execute(f"UPDATE stocks SET price = NULL, {sets}")\n`
  test('column names from a fixed list are safe inside join(), changeable ones are not', async () => {
    expect(await rules(migration('COLUMNS = ["per", "roe"]'))).not.toContain('sql-from-string')
    expect(await rules(migration('COLUMNS = load_columns()'))).toContain('sql-from-string')
    expect(await rules(migration('COLUMNS = ["per"]').replace('in COLUMNS', 'in cols'))).toContain('sql-from-string')
    expect(await rules(migration('COLUMNS = ["per"]').replace('{c} = NULL', '{c} = {cols}'))).toContain('sql-from-string')
  })
  test('a bare yield is ordinary Python', async () => {
    const text = 'async def lifespan(app):\n    try:\n        start()\n        yield\n    finally:\n        stop()\n    yield  # done\n'
    expect((await run({ 'app.py': text })).skipped.map((s) => s.what)).not.toContain('app.py')
    expect((await run({ 'app.py': `${text}def broken(:\n` })).skipped.map((s) => s.what)).toContain('app.py')
  })
})
