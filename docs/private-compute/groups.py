from math import comb
def tail(n,k,p): return sum(comb(n,i)*p**i*(1-p)**(n-i) for i in range(k,n+1))
print("privacy broken = more than t of n corrupt")
for n,t,lab in [(3,1,"3PC t=1"),(4,1,"n=4 t=1"),(7,2,"n=7 t=2 (RSS 3f+1)"),(7,3,"n=7 t=3 (<n/2)"),(11,5,"n=11 t=5"),(21,10,"n=21 t=10"),(31,15,"n=31 t=15"),(51,25,"n=51 t=25"),(21,6,"n=21 t=6 (<n/3)"),(31,10,"n=31 t=10 (<n/3)")]:
    print(f"{lab:24s}", " ".join(f"p={p}: {tail(n,t+1,p):.1e}" for p in (0.01,0.05,0.1,0.2)))
# retries: k groups
p=0.05
for n,t in [(3,1),(21,10)]:
    b=tail(n,t+1,p); print(n,t,"k=3 retries any bad:",f"{1-(1-b)**3:.1e}")
# long-lived secret over epochs: fresh group each epoch, old shares not erased; adversary later bribes
