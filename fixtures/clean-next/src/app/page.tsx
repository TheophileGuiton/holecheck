const about = { '@context': 'https://schema.org', '@type': 'WebSite', name: 'Notely' }

export default function Home() {
  return (
    <main>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(about) }} />
      <h1>Notely</h1>
    </main>
  )
}
