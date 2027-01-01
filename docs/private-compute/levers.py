from math import comb
def tail(n,k,p): return sum(comb(n,i)*p**i*(1-p)**(n-i) for i in range(k,n+1))
S=[(2,3),(3,5),(3,3),(5,5),(4,7),(11,21),(16,31),(21,21)]
print("k-of-n  "+"  ".join(f"f={f}" for f in (0.05,0.1,0.2,0.3)))
for k,n in S: print(f"{k}-of-{n}", "  ".join(f"{tail(n,k,f):.1e}" for f in (0.05,0.1,0.2,0.3)))
print("rotation, f=0.2")
for k,n in [(2,3),(3,5),(11,21),(16,31)]:
    p=tail(n,k,0.2)
    print(f"{k}-of-{n} p={p:.1e}", " ".join(f"K={K}:{1-(1-p)**K:.2e}" for K in (1,7,52,720,8760)))
# seat replacement: replacing r seats one at a time in 11-of-21 adds roughly r*P(the new seat completes a colluding set)
n,k,f=21,11,0.2
exact=tail(n-1,k-1,f)-tail(n-1,k,f)  # prob the rest has exactly k-1 colluders
print("one seat replaced, adds ~ f*P(rest has exactly k-1)=",f*exact)
print("---")
for k,n in [(11,25),(16,35),(11,21),(4,9),(3,7)]:
    print(f"{k}-of-{n}", "  ".join(f"{tail(n,k,f):.1e}" for f in (0.01,0.05,0.1,0.2,0.3)))
