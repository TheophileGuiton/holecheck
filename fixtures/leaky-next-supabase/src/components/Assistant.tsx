'use client'
import { useState } from 'react'

export function Assistant() {
  const [answer, setAnswer] = useState('')
  async function ask(formData: FormData) {
    const res = await fetch('https://api.openai.com/v1/chat/completions', {
      method: 'POST',
      headers: { Authorization: `Bearer ${process.env.NEXT_PUBLIC_OPENAI_API_KEY}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'gpt-5', messages: [{ role: 'user', content: formData.get('q') }] }),
    })
    setAnswer((await res.json()).choices[0].message.content)
  }
  return <form action={ask}><input name="q" /><button>Ask</button><p>{answer}</p></form>
}
