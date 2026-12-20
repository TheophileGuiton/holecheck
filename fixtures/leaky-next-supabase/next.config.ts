import type { NextConfig } from 'next'

const config: NextConfig = {
  env: { SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY },
}

export default config
