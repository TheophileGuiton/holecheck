'use server'
import { adminClient } from '@/lib/supabase'

export async function updatePrice(productId: string, price: number) {
  await adminClient().from('products').update({ price }).eq('id', productId)
}
