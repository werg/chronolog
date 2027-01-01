from math import log2, sqrt, prod, ceil, log, comb
P=[67043329,65929217,65077249,64946177]; Q=prod(P); N=4096
nu=73992; Ls=2973
print("log2Q=%.3f  log2(Q/2)=%.3f"%(log2(Q),log2(Q/2)))
cases=[("int4 t=2^16",16,7,512),("int8 t=2^24",24,127,512),("int8 t=2^32",32,127,512),("int8 t=2^24 d=128",24,127,128)]
for name,lt,bmax,d in cases:
    t=2**lt; score=d*bmax*bmax
    assert 2*score < t, (name, score)
    b1=d*bmax
    X=b1*nu+ceil((b1+1)/2)+nu+1   # mul_plain + fresh Enc(0) + carry
    # switched to two primes: rounding noise R*Q/q'
    qp=P[0]*P[1]; R=(1+Ls)/2; Rq=R*Q/qp
    Bmax=(Q/2 - t/2)/t - X - Rq      # largest flood F range (|F|<=B)
    lam=log2(Bmax/X)-1               # SD <= X/(2B)
    leak=log2(Q/(2*Bmax+1))
    print(f"{name:22s} score<2^{log2(score):.1f} |b|1=2^{log2(b1):.1f} X=2^{log2(X):.1f} Bmax=2^{log2(Bmax):.1f} lambda={lam:.1f} leak/query<={leak:.2f} bits (log2 t={lt})")
# malformed ct attack without extraction, full RLWE back, flood B at lambda=40 on all N coeffs
lt=24;t=2**lt;d=512;b1=d*127;X=b1*nu
B=X*2**40*N
print("full-RLWE flood for lambda=40 over N coeffs: t*B=2^%.1f vs Q/2=2^%.1f"%(log2(t*B),log2(Q/2)))
B=X*2**40
print("one-coeff flood lambda=40: t*B=2^%.1f"%(log2(t*B)))
# scaled attack with full RLWE: Delta=Q/256, noise t*B
print("scaled attack: Delta=2^%.1f vs noise t*B=2^%.1f -> bits per entry ~%.1f of 8"%(log2(Q/256),log2(t*B),8-max(0,log2(2*t*B/(Q/256)))))
# cut-and-choose with rejection sampling slack
kappa=3*N; slack=2*kappa
for name,lt,bmax,d in cases[:2]:
    t=2**lt;b1=d*bmax;Xp=b1*nu*slack
    print(f"c&c {name}: need t*X'*2^40 = 2^{log2(t*Xp)+40:.1f} vs 2^{log2(Q/2):.1f}")
# sizes
print("LWE sample 2 primes KB", (N+1)*2*26/8/1000, " full ct KB", 2*N*4*26/8/1000, "pk KB", N*4*26/8/1000)
# keyholder pairs
for n,f in [(7,2),(9,2),(5,1),(4,1)]:
    S=comb(n,f); per=comb(n-1,f); print(n,f,"S",S,"subsets/seat",per,"pairs/seat",per*per+2*per+1, "inter>=",n-2*f)
# DP example
import math
a2=127*sqrt(512); sens=127*a2; rho=0.5; sigma=sens/sqrt(2*rho)
print("sens=2^%.1f sigma=%.3g  cos-units=%.3f eps(1e-6)=%.2f"%(log2(sens),sigma,sigma/(512*127*127),rho+2*sqrt(rho*log(1e6))))
# info per query vs vector entropy
print("queries to read int8 d=512 at 24 bits:", 512*8/24)
