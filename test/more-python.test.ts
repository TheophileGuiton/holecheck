import { describe, expect, it } from 'vitest'
import { scan } from '../src/scan.ts'
import { project } from './helpers.ts'

const has = async (rule: string, files: Record<string, string> | string) => {
  const root = await project(typeof files === 'string' ? { 'app.py': files } : files)
  const report = await scan(root, { offline: true, only: ['secrets', 'access', 'input', 'settings'] })
  expect(report.skipped.filter((s) => /too complex|check failed/.test(s.reason))).toEqual([])
  return report.findings.some((f) => f.rule === rule)
}
const flask = 'from flask import Flask, request, redirect, jsonify, make_response\napp = Flask(__name__)\n'
const fast = 'from fastapi import FastAPI, Request\nfrom fastapi.responses import RedirectResponse\napp = FastAPI()\n'

const CASES: [string, string, Record<string, string> | string, Record<string, string> | string][] = [
  ['open-redirect', 'flask', `${flask}@app.route('/go')\ndef go():\n    return redirect(request.args.get('next'))\n`, `${flask}@app.route('/go')\ndef go():\n    return redirect('/item/' + request.args.get('id'))\n`],
  ['open-redirect', 'fastapi', `${fast}@app.get('/go')\nasync def go(to: str):\n    return RedirectResponse(to)\n`, `${fast}@app.get('/go')\nasync def go(to: str):\n    if not is_safe_url(to):\n        to = '/'\n    return RedirectResponse(to)\n`],
  ['nosql-from-visitor', 'mongo', `${flask}from pymongo import MongoClient\n@app.route('/f', methods=['POST'])\ndef f():\n    return str(db.users.find_one(request.get_json()))\n`, `${flask}from pymongo import MongoClient\n@app.route('/f', methods=['POST'])\ndef f():\n    return str(db.users.find_one({'name': str(request.get_json()['name'])}))\n`],
  ['xml-external-entities', 'lxml', `from lxml import etree\np = etree.XMLParser(resolve_entities=True)\n`, `from lxml import etree\np = etree.XMLParser(resolve_entities=False)\n`],
  ['mass-assignment', 'setattr', `${flask}@app.route('/u', methods=['POST'])\ndef u():\n    for k, v in request.get_json().items():\n        setattr(user, k, v)\n`, `${flask}@app.route('/u', methods=['POST'])\ndef u():\n    for k in ('name', 'bio'):\n        setattr(user, k, request.get_json()[k])\n`],
  ['cookie-without-secure', 'missing', `${flask}def f(r):\n    r.set_cookie('session', t, httponly=True)\n`, `${flask}def f(r):\n    r.set_cookie('session', t, httponly=True, secure=True)\n`],
  ['cookie-readable-by-scripts', 'missing', `${flask}def f(r):\n    r.set_cookie('session', t, secure=True)\n`, `${flask}def f(r):\n    r.set_cookie('theme', t, secure=True)\n`],
  ['token-never-expires', 'encode', `import jwt\nt = jwt.encode({'sub': uid}, KEY, algorithm='HS256')\n`, `import jwt\nt = jwt.encode({'sub': uid, 'exp': soon}, KEY, algorithm='HS256')\n`],
  ['weak-password-hash', 'sha', `import hashlib\ndef set_password(password):\n    return hashlib.sha256(password.encode()).hexdigest()\n`, `import hashlib\ndef etag(content):\n    return hashlib.sha256(content).hexdigest()\n`],
  ['weak-hash', 'md5', `import hashlib\nx = hashlib.md5(data).hexdigest()\n`, `import hashlib\nx = hashlib.md5(data, usedforsecurity=False).hexdigest()\n`],
  ['predictable-token', 'random', `import random\ndef make_token():\n    return ''.join(random.choice(LETTERS) for _ in range(20))\n`, `import random\ndef pick_color():\n    return random.choice(COLORS)\n`],
  ['error-details-shown', 'str(e)', `${flask}@app.route('/x')\ndef x():\n    try:\n        go()\n    except Exception as e:\n        return jsonify({'error': str(e)}), 500\n`, `${flask}@app.route('/x')\ndef x():\n    try:\n        go()\n    except Exception as e:\n        log.error(str(e))\n        return jsonify({'error': 'failed'}), 500\n`],
  ['secret-in-log', 'header', `logger.warning('in %s', request.headers.get('authorization'))\n`, `logger.warning('password changed for %s', user_id)\n`],
  ['open-cors', 'any site with login', `${fast}app.add_middleware(CORSMiddleware, allow_origins=['*'], allow_credentials=True)\n`, `${fast}app.add_middleware(CORSMiddleware, allow_origins=['https://shop.dev'], allow_credentials=True)\n`],
  ['open-cors', 'echoed', `${fast}@app.get('/x')\ndef x(request: Request):\n    origin = request.headers.get('origin')\n    r.headers['Access-Control-Allow-Origin'] = origin\n`, `${fast}@app.get('/x')\ndef x(request: Request):\n    r.headers['Access-Control-Allow-Origin'] = SITE\n`],
  ['encryption-check-off', 'requests', `import requests\nrequests.get(URL, verify=False)\n`, `import requests\nrequests.get(URL, verify=True)\n`],
  ['forgery-check-off', 'django', `from django.views.decorators.csrf import csrf_exempt\n@csrf_exempt\ndef pay(request):\n    charge(request.POST)\n`, `def pay(request):\n    charge(request.POST)\n`],
  ['protective-header-off', 'framing', `${fast}def f(r):\n    r.headers['X-Frame-Options'] = 'ALLOWALL'\n`, `${fast}def f(r):\n    r.headers['X-Frame-Options'] = 'DENY'\n`],
  ['debug-mode', 'on unless switched off', { 'shop/settings.py': `import os\nDEBUG = os.getenv('DEBUG', '1') == '1'\n` }, { 'shop/settings.py': `import os\nDEBUG = os.getenv('DEBUG', '0') == '1'\n` }],
  ['login-without-limit', 'fastapi', `${fast}@app.post('/login')\ndef login(body: Login):\n    if verify_password(body.password, u.hash):\n        return token(u)\n`, `${fast}@app.post('/login')\n@limiter.limit('5/minute')\ndef login(body: Login):\n    if verify_password(body.password, u.hash):\n        return token(u)\n`],
  ['signing-key-in-code', 'jwt', `import jwt\nt = jwt.encode({'exp': 1}, 'hunter22', algorithm='HS256')\n`, `import jwt\nt = jwt.encode({'exp': 1}, KEY, algorithm='HS256')\n`],
]

describe('more Python holes', () => {
  it.each(CASES)('%s: %s', async (rule, _, bad, good) => {
    expect(await has(rule, bad)).toBe(true)
    expect(await has(rule, good)).toBe(false)
  })
  it('leaves webhook management behind a login alone', async () => {
    expect(await has('unsigned-webhook', `${fast}@app.post('/webhooks')\ndef create_webhook(body: Hook, user=Depends(get_current_user)):\n    save(body)\n`)).toBe(false)
    expect(await has('unsigned-webhook', `${fast}@app.post('/webhooks/stripe')\nasync def stripe(request: Request):\n    pay(await request.json())\n`)).toBe(true)
  })
})
