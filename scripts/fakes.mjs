// Key-shaped strings are assembled here so none is ever committed.
const body = 'Zk3Qw9Lm2Xv7Bn5Tr8Yp'
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url')
const jwt = (role) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', ref: 'abcdefgh', role })}.${body}${body}`
const FAKES = {
  FAKE_STRIPE_LIVE: 'sk_' + 'live_' + body + '9f2c',
  FAKE_STRIPE_RESTRICTED: 'rk_' + 'live_' + body + '9f2c',
  FAKE_STRIPE_PUBLIC: 'pk_' + 'live_' + body + '9f2c',
  FAKE_AWS: 'AKI' + 'AZ3QW9LM2XV7BN5TR',
  FAKE_GITHUB: 'gh' + 'p_' + body + 'Hd4Jf6Gs1Kc0WqEr',
  FAKE_GITHUB_PAT: 'github' + '_pat_' + body + body,
  FAKE_OPENAI: 'sk-' + 'proj-' + body + body,
  FAKE_ANTHROPIC: 'sk-' + 'ant-api03-' + body + body,
  FAKE_SUPABASE: 'sb_' + 'secret_' + body + '_9f2c',
  FAKE_SERVICE_JWT: jwt('service_role'),
  FAKE_ANON_JWT: jwt('anon'),
  FAKE_GOOGLE: 'AI' + 'za' + (body + body).slice(0, 35),
  FAKE_OPENAI_OLD: 'sk' + '-' + body + body + 'Hd4Jf6Gs',
  FAKE_WEBHOOK_SECRET: 'wh' + 'sec_' + body + 'Hd4Jf6Gs',
  FAKE_RESEND: 're' + '_Zk3Qw9Lm_' + body + 'Hd4J',
  FAKE_DB_URL: 'postgresql:' + '//admin:' + 'Sup3rSecretPw99' + '@db.abcdefgh.supabase.co:5432/postgres',
  FAKE_SLACK: 'xox' + 'b-123456789012-' + body,
  FAKE_PRIVATE_KEY: '-----BEGIN ' + 'PRIVATE KEY-----\\nMIIEvQIBADANBgkq',
}

export function expandFakes(text) {
  return text.replace(/\{\{(FAKE_\w+)\}\}/g, (_, name) => {
    const v = FAKES[name]
    if (!v) throw new Error(`unknown fake ${name}`)
    return v
  })
}
