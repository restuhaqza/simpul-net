export function shortID(value: string | undefined): string {
  if (!value) return 'none'
  return value.length > 12 ? value.slice(0, 12) : value
}

export function formatTime(value: string): string {
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return `${date.toISOString().slice(0, 19).replace('T', ' ')}Z`
}
