import { adminClient } from '@/lib/supabase'

export async function DELETE(req: Request) {
  const { id } = await req.json()
  await adminClient().auth.admin.deleteUser(id)
  return Response.json({ ok: true })
}
