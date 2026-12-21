import{I as i}from"./chunk-ZIHS7BKD.mjs";import{t as d}from"./chunk-TNQIPMIR.mjs";import{Ca as o,Q as l,c as n,h as a}from"./chunk-FO3YN6X3.mjs";var p=`
const _h = globalThis.__chronologHost;
const _derive = _h.deriveRun;
const _parse = JSON.parse, _stringify = JSON.stringify, _TypeError = TypeError;
delete _h.deriveRun;
export function derive(request) {
  if (request === null || typeof request !== 'object' || typeof request.fn !== 'string') throw new _TypeError('DERIVE_REQUEST_INVALID');
  const wire = { fn: request.fn, inputs: request.inputs ?? null, context: request.context ?? null };
  if (request.reads === true) wire.reads = true;
  return _parse(_derive(_stringify(wire)));
}
`,y=JSON.stringify({builtin:"chronolog:derive",version:2,shim:p,key:'chronolog-drv/v2 { profile from the descriptor, fn, inputs: [{ name: "inputs", ref: cas(canonicalJson(inputs)) }], params: {}, limits from the descriptor }',context:"not in the key; an executed answer is cached per (key, cas(canonicalJson(context)))",metering:"hostBytesFuel(request bytes + answer bytes) + one host call",reads:"with reads: true, the answer is { output, reads }: the read set as the replica verified it, never part of the key",pending:"uncatchable: the invocation ends, its host resolves the request, the invocation runs again"}),h=`chronolog:derive@2:${a(l(n(y)))}`,x=1024;function f(e){return`cas:sha256-${i(n(o(e)))}`}function v(e,t){return{format:"chronolog-drv/v2",profile:t.profile,fn:e.fn,inputs:[{name:"inputs",ref:f(e.inputs)}],params:{},limits:{maxMemoryBytes:t.maxMemoryBytes,maxFuel:t.maxFuel}}}function E(e,t){let r=d(v(e,t)),s=i(n(o(e.context)));return{drvHash:r,contextHash:s,execKey:`${r}:${s}`}}var c=Symbol.for("chronolog.derivation-pending"),u=class e extends Error{constructor(r){super(`DERIVATION_PENDING:${r.fn}`);this.request=r;this.name="DerivationPendingError"}request;code="DERIVATION_PENDING";[c]=!0;static[Symbol.hasInstance](r){return typeof r=="object"&&r!==null&&(c in r||Object.prototype.isPrototypeOf.call(e.prototype,r))}};export{p as a,y as b,h as c,x as d,f as e,v as f,E as g,u as h};
