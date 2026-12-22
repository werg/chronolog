# Writes headers.json, from the repository's root: `python3 -I test/fixtures/sequence/headers.py`.
# Shares no code with the TypeScript and Rust encoders: struct and hashlib only.
import hashlib, struct, json
H=lambda *p: hashlib.sha256(b''.join(p)).digest()
log='a'*64; domain='trades'
cbor=b'\x82\x78\x40'+log.encode()+bytes([0x60+len(domain)])+domain.encode()
seq=H(b'chronolog/sequence/v1',cbor)
out=[]
for name,h,prev,at,au,ids,app in [
  ('empty',1,'11'*32,1000,990,[],None),
  ('two ids',7,'22'*32,1_700_000_000_123,1_700_000_000_000,['01'*32,'ff'*32],None),
  ('two ids, state before',7,'22'*32,1_700_000_000_123,1_700_000_000_000,['01'*32,'ff'*32],('test/list/v1','33'*32)),
  ('another format',7,'22'*32,1_700_000_000_123,1_700_000_000_000,['01'*32,'ff'*32],('test/list/v2','33'*32)),
  ('longest format, zero root',7,'22'*32,1_700_000_000_123,1_700_000_000_000,['01'*32,'ff'*32],('f'*32,'00'*32)),
]:
  idsh=H(b'chronolog/sequence-ids/v1',struct.pack('<I',len(ids)),*map(bytes.fromhex,ids))
  hdr=struct.pack('<Q',h)+bytes.fromhex(prev)+struct.pack('<qqI',at,au,len(ids))+idsh+(b'\0' if app is None else b'\1'+app[0].encode().ljust(32,b'\0')+bytes.fromhex(app[1]))
  out.append(dict(name=name,logId=log,domain=domain,batch=dict(height=h,prev=prev,atMs=at,authorityMs=au,ids=ids,**({} if app is None else {'stateBefore':dict(format=app[0],root=app[1])})),idsHash=idsh.hex(),header=hdr.hex(),digest=H(b'chronolog/sequence-header/v1',seq,hdr).hex()))
json.dump(out,open('test/fixtures/sequence/headers.json','w'),indent=2); open('test/fixtures/sequence/headers.json','a').write('\n')
