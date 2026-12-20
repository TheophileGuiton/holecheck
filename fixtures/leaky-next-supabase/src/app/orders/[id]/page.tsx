import { redirect } from 'next/navigation'
import { adminClient, userClient } from '@/lib/supabase'

export default async function OrderPage({ params }: { params: Promise<{ id: string }> }) {
  const { data: { user } } = await (await userClient()).auth.getUser()
  if (!user) redirect('/login')

  const { id } = await params
  const { data: order } = await adminClient().from('orders').select('*').eq('id', id).single()
  return (
    <main>
      <h1>Order {order.id}</h1>
      <p>{order.full_name}, {order.address}</p>
      <p>Total: {order.total}</p>
    </main>
  )
}
