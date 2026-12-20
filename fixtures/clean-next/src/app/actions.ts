'use server'
import { userClient } from '@/lib/supabase'

export async function deleteNote(id: string) {
  const supabase = await userClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) throw new Error('Please log in')
  await supabase.from('notes').delete().eq('id', id).eq('user_id', user.id)
}
