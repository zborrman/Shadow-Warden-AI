// A mailto: link for an address someone else typed (a buyer's order request).
// The address is percent-encoded so that "?", "&", "#" or "%" in it cannot add
// recipients (cc/bcc/to), a subject or a body to the seller's draft; "@" is kept
// readable. The gateway's email check allows those characters, so the encoding has
// to happen here, where the link is built.
export function mailtoHref(email: string, fields: { subject?: string; body?: string } = {}): string {
  const to = encodeURIComponent(email).replace(/%40/g, '@')
  const query = Object.entries(fields)
    .filter(([, v]) => v)
    .map(([k, v]) => `${k}=${encodeURIComponent(v as string)}`)
    .join('&')
  return `mailto:${to}${query ? `?${query}` : ''}`
}
