export function Clip({ clip }) {
  return <article><h2>{clip.title}</h2><div dangerouslySetInnerHTML={{ __html: clip.body }} /></article>
}
