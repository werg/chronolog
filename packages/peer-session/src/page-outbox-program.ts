/** The outbox topic a page binds (`outbox.install`) in one of its public domains. */
export const PAGE_OUTBOX_TOPIC = 'chronolog.outbox'

/**
 * The outbox program. `consent` / `withdraw` (administrators only) declare, signed on the source
 * log, which export (by name and `pageExportDigest`) the page consents to share and with which page
 * logs (`'*'`: anyone). `deliver` records the latest delivery per (recipient log, export name) and
 * is refused unless the export is consented to that recipient. A delivery names a certificate; it
 * vouches for nothing (receivers verify the certificate, its consent included).
 */
export const PAGE_OUTBOX_PROGRAM = `const HEX = /^[0-9a-f]{64}$/
const REF = /^cas:sha256-[0-9a-f]{64}$/
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/
const invalid = { ok: false, code: 'outbox:invalid' }
function covers(consent, to) { return consent !== undefined && (consent.to === '*' || consent.to.includes(to)) }
export default {
  reduce(state, tx, ctx) {
    const s = { deliveries: {}, consents: {}, ...(state || {}) }
    const p = tx.payload
    if (p === null || typeof p !== 'object' || typeof p.name !== 'string' || !NAME.test(p.name)) return invalid
    if (tx.intent === 'deliver') {
      if (Object.keys(p).length !== 3 || typeof p.to !== 'string' || !HEX.test(p.to) || typeof p.certificate !== 'string' || !REF.test(p.certificate)) return invalid
      if (!covers(s.consents[p.name], p.to)) return { ok: false, code: 'outbox:not_consented' }
      const deliveries = { ...s.deliveries, [p.to + '/' + p.name]: { to: p.to, name: p.name, certificate: p.certificate, author: tx.author, at: tx.authorTimestampMs } }
      return { ok: true, state: { ...s, deliveries } }
    }
    if (tx.intent === 'consent' || tx.intent === 'withdraw') {
      if (!ctx.can('administrator')) return { ok: false, code: 'outbox:administrator_only' }
      const consents = { ...s.consents }
      if (tx.intent === 'withdraw') {
        if (Object.keys(p).length !== 1) return invalid
        delete consents[p.name]
        return { ok: true, state: { ...s, consents } }
      }
      const to = p.to
      if (Object.keys(p).length !== 3 || typeof p.export !== 'string' || !HEX.test(p.export)) return invalid
      if (to !== '*' && (!Array.isArray(to) || to.length === 0 || to.length > 64 || to.some((t, i) => typeof t !== 'string' || !HEX.test(t) || (i > 0 && to[i - 1] >= t)))) return invalid
      consents[p.name] = { name: p.name, export: p.export, to, at: tx.authorTimestampMs }
      return { ok: true, state: { ...s, consents } }
    }
    return { ok: false, code: 'outbox:unknown' }
  },
  query(state, input) {
    const s = state || {}
    if (input && typeof input.consent === 'string') return (s.consents && s.consents[input.consent]) || null
    const all = Object.keys(s.deliveries || {}).sort().map(k => s.deliveries[k])
    return input && typeof input.to === 'string' ? all.filter(d => d.to === input.to) : all
  },
}
`

/** The projection whose replay proves an export's consent: the outbox program's consent query. */
export function pageConsentProjection(name: string): { readonly kind: 'query'; readonly topic: string; readonly input: { readonly consent: string } } {
  return { kind: 'query', topic: PAGE_OUTBOX_TOPIC, input: { consent: name } }
}
