"""Read-only verified reference excerpts; original training archives remain frozen."""
import csv, hashlib, json, math, struct, zipfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
REF=HERE/"references"
PIN={
 "medium": ("v39ext_train_20261222T205933Z_3fdbf4c8.zip","cb379ac71e3da91052c0e527b2ba5d2a716556af7ba378cb9d3c2b50d09436d4",26698,"2175162780d62587012525c3d1e2bb26cf379dc4f668673cb0cf0a5bfbb9c4b5"),
 "large": ("v39ext_train_20261222T212719Z_11d86b63.zip","cf06f33bdd2232e59f848a3d07027c05e3a5d4a8bd73941b858f04b8df9d78cf",105866,"e9c7ec40be1bf484328b175c08082977b98601a799aa4c937bff9aee6aa964d1"),
}
PART="84bfe4d12e0572e302557117fe73109a64fe0167a766e0992eb813211429381e"
MEMBERS=("config.json","environment.json","setup.json","status.json","audit.json","partition.json","model_0.json","rounds.csv")
def need(ok,msg):
    if not ok: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def model_sha(v):
    need(all(math.isfinite(float(x)) for x in v),"nonfinite model")
    return sha(b"VRAC-MODEL-f64\x00"+struct.pack(">Q",len(v))+struct.pack(">"+str(len(v))+"d",*v))
def manifest(b):
    out={}
    for line in b.decode().splitlines():
        h,n=line.split("  ",1);need(n not in out,"duplicate manifest member");out[n]=h
    return out

def validate_original(p,model):
    """Full source archive byte verification and all manifest/source members."""
    fn,h,dim,initial_hash=PIN[model]
    need(p.name==fn and sha(p.read_bytes())==h,"original archive SHA mismatch")
    with zipfile.ZipFile(p) as z:
        names=z.namelist();need(len(names)==len(set(names)),"duplicate ZIP member")
        entries=manifest(z.read("SHA256SUMS"))
        for n,d in entries.items():need(sha(z.read(n))==d,"member mismatch "+n)
        for n,d in json.loads(z.read("source.json")).items():need(sha(z.read("source/"+n))==d,"source mismatch "+n)
        initial=json.loads(z.read("model_0.json"))
        need(len(initial)==dim and model_sha(initial)==initial_hash,"original initial mismatch")
        rows=list(csv.DictReader(z.read("rounds.csv").decode().splitlines()))
        need(len(rows)==50,"reference round count")
        for r,row in enumerate(rows,1):
            need(int(row["round"])==r and model_sha(json.loads(z.read(f"model_{r}.json")))==row["model_sha256"],"reference round/model mismatch")
        return {n:z.read(n) for n in (*MEMBERS,"SHA256SUMS")}

def historical(model):
    fn,h,dim,initial_hash=PIN[model];d=REF/model
    receipt=json.loads((d/"receipt.json").read_bytes())
    need(receipt["archive"]==fn and receipt["archive_sha256"]==h,"reference provenance")
    entries=manifest((d/"SHA256SUMS").read_bytes())
    for n in MEMBERS:need(sha((d/n).read_bytes())==entries[n],"reference bytes mismatch "+n)
    j=lambda n:json.loads((d/n).read_bytes())
    c=j("config.json")["config"];s=j("setup.json");a=j("audit.json")
    wanted=dict(dataset="mnist",model=model,clients=5,rounds=50,kind="iid",samples=0,seed=2026,epochs=1,batch=32,lr=.15,protocol="v39",packing=51,packing_enabled=True,threshold=3,bits=2048)
    need(all(c.get(k)==v for k,v in wanted.items()),"reference configuration mismatch")
    need(j("status.json")["status"]=="PASS" and a["accepted"] and a["finalized_rounds"]==50 and not a["fault_records"],"reference not accepted")
    initial=j("model_0.json")
    need(len(initial)==dim and model_sha(initial)==initial_hash==s["initial"],"reference initial model mismatch")
    need(sha((d/"partition.json").read_bytes())==PART==s["partition_sha256"],"reference partition hash")
    parts={int(k):v for k,v in j("partition.json").items()}
    need(sorted(parts)==list(range(1,6)) and all(len(v)==12000 for v in parts.values()) and sorted(x for v in parts.values() for x in v)==list(range(60000)),"reference partition invalid")
    rows=list(csv.DictReader((d/"rounds.csv").read_text().splitlines()))
    need(len(rows)==50 and all(int(row["round"])==i for i,row in enumerate(rows,1)),"reference trajectory invalid")
    return dict(initial=initial,parts=parts,rows=rows,archive=fn,archive_sha256=h,environment=j("environment.json"),receipt=receipt)
if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("--original-dir",type=Path);a=p.parse_args()
    for m,(fn,*_) in PIN.items():
        v=historical(m)
        if a.original_dir:
            fs=validate_original(a.original_dir/fn,m)
            for n,b in fs.items():need((REF/m/n).read_bytes()==b,"excerpt mismatch "+n)
        print(m,v["archive"],len(v["initial"]),len(v["rows"]),v["rows"][-1]["accuracy_pct"],"PASS")
