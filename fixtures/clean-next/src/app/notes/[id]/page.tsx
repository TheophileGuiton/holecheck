import { notFound, redirect } from 'next/navigation'
import { userClient } from '@/lib/supabase'

export default async function NotePage({ params }: { params: Promise<{ id: string }> }) {
  const supabase = await userClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) redirect('/login')

  const { id } = await params
  const { data: note } = await supabase.from('notes').select('title, body').eq('id', id).eq('user_id', user.id).single()
  if (!note) notFound()
  return <main><h1>{note.title}</h1><p>{note.body}</p></main>
}
