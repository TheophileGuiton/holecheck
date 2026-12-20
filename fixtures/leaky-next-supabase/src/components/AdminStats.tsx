'use client'
import { createClient } from '@supabase/supabase-js'
import { useEffect, useState } from 'react'

const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)

export function AdminStats() {
  const [count, setCount] = useState(0)
  useEffect(() => {
    supabase.from('orders').select('*', { count: 'exact', head: true }).then((r) => setCount(r.count ?? 0))
  }, [])
  return <p>{count} orders</p>
}
