#!/usr/bin/env python3
"""Stdlib verifier for KSR-9T-P. Re-derives the instrument gate and all four
contrasts from the committed salts with an independent implementation."""
import hashlib, itertools, json, math, random, shutil, sys, tempfile
from pathlib import Path
F=list(range(8)); LITS=[(f,p) for f in F for p in (True,False)]; Q=10; SESOI=0.05
SALTS=("ksr9t-a-2026-12-02","ksr9t-b-2026-12-02"); G0=(1.0,0.3,0.0); P1=(0.0,1.0,0.5)
def sha(b): return hashlib.sha256(b.encode() if isinstance(b,str) else b).hexdigest()
def tm(t,x):
    ls=(t,) if isinstance(t[0],int) else t
    return all(bool((x>>f)&1)==p for f,p in ls)
def rm(r,x): return any(tm(t,x) for t in r)
def rule(rng,L): return tuple(sorted(tuple(sorted((f,rng.random()<.5) for f in rng.sample(F,L))) for _ in range(2)))
def cands(truth,rng,L,n=40):
    out=[truth]
    while len(out)<n:
        c=rule(rng,L)
        if c not in out: out.append(c)
    return out
def rs(x,P): return P[0]*bin(x).count("1")+P[1]*(bin(x).count("1")%2)+P[2]*((x>>0)&1)
def pick(truth,P,seed,L):
    C=cands(truth,random.Random(seed),L); order=sorted(range(256),key=lambda x:(-rs(x,P),x))[:Q]
    alive=[c for c in C if all(rm(c,x)==rm(truth,x) for x in order)]
    return (alive[0] if alive else None)
def paired(a,b):
    d=[x-y for x,y in zip(a,b)]; n=len(d); m=sum(d)/n
    v=sum((x-m)**2 for x in d)/(n-1); se=math.sqrt(v/n) if v else 0.0
    ci=(m-1.96*se,m+1.96*se)
    return {"n":n,"mean_diff":round(m,4),"ci95":[round(ci[0],4),round(ci[1],4)],
            "mde80":round(2.802*se,4) if se else 0.0,
            "classification":("CONFIRMED" if ci[0]>0 and m>=SESOI else "NEGATIVE" if ci[1]<0 else "INCONCLUSIVE")}
def derive(L,n,si):
    salt=SALTS[si]; rng=random.Random(int(sha(f"{salt}:{L}:{L==4}")[:12],16))
    [rng.random() for _ in range(4)]  # engine consumed four draws for an unused P before the pilot
    ch=0
    for i in range(12):
        t=rule(rng,L); ch+=int(pick(t,G0,i,L)!=pick(t,P1,i,L))
    gate=ch/12
    v={"G0":[],"P":[]}
    for i in range(n):
        t=rule(rng,L); s=int(sha(f"{salt}:s:{L}:{i}")[:12],16)
        for k,P in (("G0",G0),("P",P1)): v[k].append(1 if pick(t,P,s,L)==t else 0)
    return round(gate,3),paired(v["P"],v["G0"])
def check(b):
    errs=[]; man=json.loads((b/"MANIFEST.json").read_text())
    body={k:v for k,v in man.items() if k!="signature_hex"}
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["public_key_hex"])).verify(
            bytes.fromhex(man["signature_hex"]),json.dumps(body,sort_keys=True,separators=(",",":")).encode())
    except Exception as e: errs.append(f"signature {e}")
    for n_,h in man["files"].items():
        p=b/n_
        if not p.exists() or sha(p.read_bytes())!=h: errs.append(f"hash {n_}")
    rep=json.loads((b/"KSR9T_POWERED_REPORT.json").read_text())
    if man.get("external_reproductions")!=0: errs.append("external")
    for si,r in enumerate(rep["runs"]):
        g,c=derive(r["L"],r["n"],si//2 if False else (0 if r["salt"].startswith("ksr9t-a") else 1))
        if g!=r["gate"]: errs.append(f"gate {r['salt']} L{r['L']} {g}!={r['gate']}")
        for k in ("mean_diff","ci95","mde80","classification"):
            if c[k]!=r[k]: errs.append(f"{r['salt']} L{r['L']} {k}")
    return errs
def main():
    b=Path(sys.argv[1]); 
    if "--tamper" in sys.argv:
        from cryptography.hazmat.primitives import serialization
        key=serialization.load_pem_private_key((b.parent/"keys"/"ksr9t.pem").read_bytes(),None)
        cases=[("verdict",lambda d:d.__setitem__("verdict","INCONCLUSIVE")),
               ("gate",lambda d:d["runs"][0].__setitem__("gate",0.1)),
               ("diff",lambda d:d["runs"][1].__setitem__("mean_diff",0.001)),
               ("ci",lambda d:d["runs"][2].__setitem__("ci95",[-0.1,0.1])),
               ("class",lambda d:d["runs"][3].__setitem__("classification","INCONCLUSIVE")),
               ("hyp",lambda d:d["hypotheses"]["H1_L3"].__setitem__("supported",False))]
        ok=0; rows=[]
        for name,fn in cases:
            t=Path(tempfile.mkdtemp())
            for p in b.rglob("*"):
                if p.is_file():
                    q=t/p.relative_to(b); q.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(p,q)
            d=json.loads((t/"KSR9T_POWERED_REPORT.json").read_text()); fn(d)
            (t/"KSR9T_POWERED_REPORT.json").write_text(json.dumps(d,indent=1))
            m=json.loads((t/"MANIFEST.json").read_text()); m["files"]["KSR9T_POWERED_REPORT.json"]=sha((t/"KSR9T_POWERED_REPORT.json").read_bytes())
            body={k:v for k,v in m.items() if k!="signature_hex"}
            m["signature_hex"]=key.sign(json.dumps(body,sort_keys=True,separators=(",",":")).encode()).hex()
            (t/"MANIFEST.json").write_text(json.dumps(m,indent=1))
            e=check(t); ok+=bool(e); rows.append({"mutation":name,"rejected":bool(e),"reason":e[0] if e else "NOT CAUGHT"})
            shutil.rmtree(t,ignore_errors=True)
        print(json.dumps({"total":len(cases),"rejected":ok,"all_rejected":ok==len(cases),"rows":rows},indent=1))
        return 0 if ok==len(cases) else 1
    e=check(b); print(json.dumps({"passed":not e,"errors":e},indent=1)); return 0 if not e else 1
if __name__=="__main__": sys.exit(main())
