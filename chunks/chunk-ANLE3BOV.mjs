import{E as n,Qa as s}from"./chunk-7YHQNYHZ.mjs";var r="risc0-sequence";function c(t,o){let e=s(t,r,Math.max(o,n));if(e===void 0||e.registry!=="proof")throw new Error("REGISTRY_NAME_UNKNOWN");return e}var i="chronolog.outbox",l=`const HEX = /^[0-9a-f]{64}$/
const CHANNEL = /^channel:[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}$/
const REF = /^cas:sha256-[0-9a-f]{64}$/
const NAME = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/
const B64 = /^[A-Za-z0-9+/]{4412}$/
const invalid = { ok: false, code: 'outbox:invalid' }
function validDeliveryTarget(to) { return typeof to === 'string' && (to === '*' || HEX.test(to) || CHANNEL.test(to)) }
function covers(consent, to) {
  if (consent === undefined) return false
  if (to === '*' || CHANNEL.test(to)) return consent.to === '*'
  return consent.to === '*' || consent.to.includes(to)
}
export default {
  reduce(state, tx, ctx) {
    const s = { deliveries: {}, consents: {}, attestations: {}, ...(state || {}) }
    const p = tx.payload
    if (p === null || typeof p !== 'object' || typeof p.name !== 'string' || !NAME.test(p.name)) return invalid
    if (tx.intent === 'deliver') {
      if (Object.keys(p).length !== 3 || !validDeliveryTarget(p.to) || typeof p.certificate !== 'string' || !REF.test(p.certificate)) return invalid
      if (!covers(s.consents[p.name], p.to)) return { ok: false, code: 'outbox:not_consented' }
      const deliveries = { ...s.deliveries, [p.to + '/' + p.name]: { to: p.to, name: p.name, certificate: p.certificate, author: tx.author, at: tx.authorTimestampMs } }
      return { ok: true, state: { ...s, deliveries } }
    }
    if (tx.intent === 'attest') {
      if (Object.keys(p).length !== 3 || typeof p.statement !== 'string' || !HEX.test(p.statement) || typeof p.signature !== 'string' || !B64.test(p.signature)) return invalid
      const mine = { ...(s.attestations[p.name] || {}) }
      if (mine[tx.author] === undefined && Object.keys(mine).length >= 256) return { ok: false, code: 'outbox:attestation_limit' }
      mine[tx.author] = { statement: p.statement, signature: p.signature, at: tx.authorTimestampMs }
      return { ok: true, state: { ...s, attestations: { ...s.attestations, [p.name]: mine } } }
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
      const quorum = p.quorum
      if (Object.keys(p).length !== (quorum === undefined ? 3 : 4) || typeof p.export !== 'string' || !HEX.test(p.export)) return invalid
      if (quorum !== undefined && (!Number.isSafeInteger(quorum) || quorum < 1 || quorum > 64)) return invalid
      if (to !== '*' && (!Array.isArray(to) || to.length === 0 || to.length > 64 || to.some((t, i) => typeof t !== 'string' || !HEX.test(t) || (i > 0 && to[i - 1] >= t)))) return invalid
      consents[p.name] = { name: p.name, export: p.export, to, at: tx.authorTimestampMs, ...(quorum === undefined ? {} : { quorum }) }
      return { ok: true, state: { ...s, consents } }
    }
    return { ok: false, code: 'outbox:unknown' }
  },
  query(state, input) {
    const s = state || {}
    if (input && typeof input.consent === 'string') return (s.consents && s.consents[input.consent]) || null
    if (input && typeof input.attestations === 'string' && typeof input.statement === 'string') {
      const mine = (s.attestations && s.attestations[input.attestations]) || {}
      return Object.keys(mine).sort().filter(k => mine[k].statement === input.statement).map(k => ({ key: k, signature: mine[k].signature }))
    }
    const all = Object.keys(s.deliveries || {}).sort().map(k => s.deliveries[k])
    if (input && typeof input.to === 'string') {
      const includeBroadcast = input.includeBroadcast === true
      const channels = Array.isArray(input.channels) ? new Set(input.channels) : null
      return all.filter(d => d.to === input.to || (includeBroadcast && d.to === '*') || (channels !== null && channels.has(d.to)))
    }
    if (input && Array.isArray(input.channels)) {
      const channels = new Set(input.channels)
      return all.filter(d => d.to === '*' || channels.has(d.to))
    }
    return all
  },
}
`;function f(t){return{kind:"query",topic:i,input:{consent:t}}}export{c as a,i as b,l as c,f as d};
