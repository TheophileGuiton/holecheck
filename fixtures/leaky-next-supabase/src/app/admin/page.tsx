import { redirect } from 'next/navigation'
import { AdminStats } from '@/components/AdminStats'
import { PriceForm } from '@/components/PriceForm'
import { userClient } from '@/lib/supabase'

export default async function AdminPage() {
  const { data: { user } } = await (await userClient()).auth.getUser()
  if (user?.app_metadata.role !== 'admin') redirect('/')
  return <main><AdminStats /><PriceForm /></main>
}
