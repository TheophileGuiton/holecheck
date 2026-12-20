'use client'
import { updatePrice } from '@/app/actions'

export function PriceForm() {
  return (
    <form action={(data) => updatePrice(String(data.get('id')), Number(data.get('price')))}>
      <input name="id" /><input name="price" type="number" /><button>Save</button>
    </form>
  )
}
