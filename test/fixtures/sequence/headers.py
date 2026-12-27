# Writes headers.json and rules-age.json, from the repository's root: `python3 -I test/fixtures/sequence/headers.py`.
# Shares no code with the TypeScript and Rust encoders: struct, hashlib and the BLAKE3 below only.
import hashlib, struct, json
H=lambda *p: hashlib.sha256(b''.join(p)).digest()

# BLAKE3 of up to one chunk (1,024 bytes), plain or keyed
IV=(0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19)
ORDER=(2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8)
M=0xffffffff
def compress(cv,block,length,flags):
  m=list(struct.unpack('<16I',block.ljust(64,b'\0'))); v=[*cv,*IV[:4],0,0,length,flags]
  def g(a,b,c,d,x,y):
    for add,r1,r2 in ((x,16,12),(y,8,7)):
      v[a]=(v[a]+v[b]+add)&M; t=v[d]^v[a]; v[d]=(t>>r1|t<<32-r1)&M
      v[c]=(v[c]+v[d])&M; t=v[b]^v[c]; v[b]=(t>>r2|t<<32-r2)&M
  for _ in range(7):
    for i,q in enumerate(((0,4,8,12),(1,5,9,13),(2,6,10,14),(3,7,11,15),(0,5,10,15),(1,6,11,12),(2,7,8,13),(3,4,9,14))): g(*q,m[2*i],m[2*i+1])
    m=[m[i] for i in ORDER]
  return [v[i]^v[i+8] for i in range(8)]
def blake3(data,key=None):
  assert len(data)<=1024
  cv,mode=(IV,0) if key is None else (struct.unpack('<8I',key),16)
  blocks=[data[i:i+64] for i in range(0,len(data),64)] or [b'']
  for i,b in enumerate(blocks): cv=compress(cv,b,len(b),mode|(1 if i==0 else 0)|(2|8 if i==len(blocks)-1 else 0))
  return struct.pack('<8I',*cv)
assert blake3(b'').hex()=='af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
assert blake3(b'abc').hex()=='6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85'

# The root of a list of byte strings of 32 (docs/STATE_TREE.md)
use=lambda name: blake3(b'chronolog/state-tree/v1/'+name)
VALUE,INNER,TOP=use(b'value'),use(b'list-inner'),use(b'top')
def ids_root(ids):
  row=[blake3(b'\x58\x20'+i,VALUE) for i in ids]; empty=bytes(32)
  while len(row)>1:
    if len(row)%2: row.append(empty)
    row=[blake3(row[i]+row[i+1],INNER) for i in range(0,len(row),2)]; empty=blake3(empty+empty,INNER)
  return blake3((row[0] if row else empty)+b'\2'+struct.pack('<Q',len(ids))+bytes(23),TOP)

log='a'*64; domain='trades'
cbor=b'\x82\x78\x40'+log.encode()+bytes([0x60+len(domain)])+domain.encode()
seq=H(b'chronolog/sequence/v1',cbor)
two=['01'*32,'ff'*32]; late=(7,'22'*32,1_700_000_000_123,1_700_000_000_000); none=(0,'00'*32); programs='44'*32; authority='55'*32
state=lambda format='test/list/v1',root='33'*32,key=0,authority=authority: dict(format=format,root=root,key=key,authority=authority)
out=[]
for name,(h,prev,at,au),step,progs,ids,app in [
  ('empty',(1,'11'*32,1000,990),none,programs,[],None),
  ('two ids',late,none,programs,two,None),
  ('five ids',late,none,programs,[f'{n:064x}' for n in range(1,6)],None),
  ('other programs',late,none,'45'*32,two,None),
  ('after a step',late,(1,'66'*32),programs,two,None),
  ('after another step in its place',late,(1,'67'*32),programs,two,None),
  ('the largest number of steps',late,(2**32-1,'66'*32),programs,two,None),
  ('two ids, state before',late,none,programs,two,state()),
  ('after a step, state before',late,(1,'66'*32),programs,two,state()),
  ('another format',late,none,programs,two,state(format='test/list/v2')),
  ('a private state',late,none,programs,two,state(key=1)),
  ('the largest key number',late,none,programs,two,state(key=2**32-1)),
  ('another authority',late,none,programs,two,state(authority='56'*32)),
  ('longest format, zero root',late,none,programs,two,state(format='f'*32,root='00'*32)),
]:
  root=ids_root([*map(bytes.fromhex,ids)])
  hdr=struct.pack('<Q',h)+bytes.fromhex(prev)+struct.pack('<I',step[0])+bytes.fromhex(step[1])+struct.pack('<qq',at,au)+bytes.fromhex(progs)+struct.pack('<I',len(ids))+root
  hdr+=b'\0' if app is None else b'\1'+app['format'].encode().ljust(32,b'\0')+bytes.fromhex(app['root'])+struct.pack('<I',app['key'])+bytes.fromhex(app['authority'])
  batch=dict(height=h,prev=prev,step=dict(number=step[0],hash=step[1]),atMs=at,authorityMs=au,programs=progs,ids=ids,**({} if app is None else {'stateBefore':app}))
  out.append(dict(name=name,logId=log,domain=domain,batch=batch,idsRoot=root.hex(),header=hdr.hex(),digest=H(b'chronolog/sequence-header/v2',seq,hdr).hex()))
with open('test/fixtures/sequence/headers.json','w') as f: json.dump(out,f,indent=2); f.write('\n')

# How old the rules can be that a batch goes by. `context` is what the verifier is told, up to its members: windowMs, then rulesMs
none=-2**63; ages=[]
for name,window,rules,at,authority,count,stands in [
  ('as old as the window, where nothing else is said',600_000,None,1_000_000,400_000,1,True),
  ('older than that',600_000,None,1_000_000,399_999,1,False),
  ('a branch that waits longer for the rules than for a late entry',600_000,86_400_000,86_401_000,1_000,1,True),
  ('and no longer',600_000,86_400_000,86_401_000,999,1,False),
  ('a branch that lets late entries in for longer than old rules',600_000,60_000,1_000_000,940_000,1,True),
  ('but no older rules',600_000,60_000,1_000_000,939_999,1,False),
  ('a batch without entries goes by rules of any age',600_000,60_000,1_000_000,0,0,True),
]:
  said=window if rules is None else rules
  context=b'\0\0'+seq+struct.pack('<I',0)+bytes(32)+struct.pack('<qqq',0,window,said)+bytes(8)+H(b'chronolog/sequence-genesis/v1',seq)+struct.pack('<qqqI',none,none,none,0)
  ages.append(dict(name=name,logId=log,domain=domain,windowMs=window,**({} if rules is None else {'rulesMs':rules}),atMs=at,authorityMs=authority,count=count,stands=stands,context=context.hex()))
with open('test/fixtures/sequence/rules-age.json','w') as f: json.dump(ages,f,indent=2); f.write('\n')
