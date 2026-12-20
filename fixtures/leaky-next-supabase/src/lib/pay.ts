export async function createCheckout(priceId: string) {
  const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
    method: 'POST',
    headers: { Authorization: 'Bearer {{FAKE_STRIPE_LIVE}}' },
    body: new URLSearchParams({ 'line_items[0][price]': priceId, 'line_items[0][quantity]': '1', mode: 'payment' }),
  })
  return res.json()
}
