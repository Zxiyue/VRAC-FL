"""Immutable v39_ext overlay: file and archive verification / public evidence."""
from __future__ import annotations
import csv, hashlib, json, os, shutil, sys, time, zipfile
from pathlib import Path

HERE=Path(__file__).resolve().parent
BASE=Path(os.environ.get("VRAC_BASE", "/root/VRAC/revisions/VRAC_v39_ext")).resolve()
ROOT=Path(os.environ.get("VRAC_HOME", "/root/VRAC")).resolve()
DATA=Path(os.environ.get("VRAC_DATA_ROOT", str(ROOT/"data"))).resolve()
ARCHIVES=Path(os.environ.get("VRAC_ARCHIVES", str(ROOT/"exports/experiment_packages"))).resolve()
BASE_SHA="773b64646b0ab1c7357f21b68bc957e744ac743d4518e52acdc8dcbc29acc6da"
CIFAR={
    "iid": ("v39ext_train_20261222T201110Z_dd6846d4.zip","9fd5cf9b6320126000591500e62518ac49c7b3505226b07d277c2484dcabfc34"),
    "noniid": ("v39ext_train_20261222T202347Z_dfacab85.zip","e91ec4d8180d15bbfd444d03790c903e40aa36fea67ac2ec9cdb214a0d537f35"),
}
FLAGS=("VRAC_V39_TRANSPORT","VRAC_V39_SERIALIZE","VRAC_V39_LAGRANGE","VRAC_V39_BATCH","VRAC_V39_FIXED_BASE")
def require(cond,msg):
    if not cond: raise ValueError(msg)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(path):
    h=hashlib.sha256()
    with open(path,"rb") as f:
        for b in iter(lambda:f.read(1024*1024),b""):h.update(b)
    return h.hexdigest()
def dump(p,x):
    p=Path(p); tmp=p.with_suffix(p.suffix+".tmp")
    tmp.write_text(json.dumps(x,indent=2,ensure_ascii=False,allow_nan=False)+"\n",encoding="utf8")
    os.replace(tmp,p)
def load(p):return json.loads(Path(p).read_bytes())
def append(p,**d):
    p=Path(p); new=not p.exists()
    with p.open("a",newline="",encoding="utf8") as f:
        w=csv.DictWriter(f,fieldnames=list(d))
        if new:w.writeheader()
        w.writerow(d);f.flush()
def check_manifest(path,root,expected=None):
    require(path.is_file(),"missing source manifest "+str(path))
    if expected:require(digest(path)==expected,"base revision manifest does not match frozen v39_ext")
    seen=set()
    for line in path.read_text().splitlines():
        h,name=line.split("  ",1); p=(root/name).resolve()
        require(p.is_relative_to(root.resolve()) and p.is_file() and name not in seen,"unsafe/missing manifest file "+name)
        require(digest(p)==h,"source hash mismatch "+name);seen.add(name)
    require(bool(seen),"empty manifest")
    return len(seen)
def verify_base():
    return check_manifest(BASE/"SHA256SUMS",BASE,BASE_SHA)
def verify_zip(path,expected=None):
    if expected:require(digest(path)==expected,"pinned archive SHA256 differs: "+path.name)
    else:
        side=Path(str(path)+".sha256")
        require(side.is_file() and side.read_text().split()[0]==digest(path),"archive checksum mismatch or absent: "+path.name)
    with zipfile.ZipFile(path) as z:
        require(len(z.namelist())==len(set(z.namelist())),"duplicate archive entries")
        for line in z.read("SHA256SUMS").decode().splitlines():
            h,name=line.split("  ",1);require(sha(z.read(name))==h,"archive member hash mismatch "+name)
        if "source.json" in z.namelist():
            for name,h in json.loads(z.read("source.json")).items():
                require(sha(z.read("source/"+name))==h,"archive source mismatch "+name)
        require(json.loads(z.read("status.json"))["status"]=="PASS","archive is not a PASS")
def read_cifar(kind):
    from vrac.records import public_audit,model_hash
    fn,expected=CIFAR[kind]; p=ARCHIVES/fn
    verify_zip(p,expected)
    with zipfile.ZipFile(p) as z:
        j=lambda n:json.loads(z.read(n))
        c=j("config.json")["config"]; setup=j("setup.json")
        wanted=dict(dataset="cifar10",model="tiny",kind=kind,clients=5,rounds=50,samples=0,seed=2026,epochs=1,lr=.15,batch=32,packing_enabled=True,packing=51,protocol="v39",threshold=3,bits=2048)
        require(all(c.get(k)==v for k,v in wanted.items()),"CIFAR source config mismatch")
        require(all(c["optimization_flags"].get(k)=="on" for k in FLAGS),"optimization mismatch")
        parts={int(k):v for k,v in j("partition.json").items()}
        require(sha(z.read("partition.json"))==setup["partition_sha256"],"partition file digest")
        require(sorted(parts)==list(range(1,6)) and all(len(v)==10000 for v in parts.values()) and sorted(x for v in parts.values() for x in v)==list(range(50000)),"CIFAR partition invalid")
        models={i:j(f"model_{i}.json") for i in range(51)}
        require(len(models[0])==8786 and model_hash(models[0])==setup["initial"],"initial model mismatch")
        records=j("records.json"); receipts=j("receipts.json")
        result=public_audit(records,setup["kgc_pub"],models)
        require(result["accepted"] and result["finalized_rounds"]==50 and result["fault_records"]==0 and len(receipts)==len(records)==51,"frozen source audit")
        rows=list(csv.DictReader(z.read("rounds.csv").decode().splitlines()))
        require(len(rows)==50 and all(int(r["round"])==i and r["model_sha256"]==model_hash(models[i]) for i,r in enumerate(rows,1)),"frozen trajectory")
        return dict(archive=p.name,archive_sha256=expected,parts=parts,models=models,records=records,receipts=receipts,kgc_pub=setup["kgc_pub"],rows=rows,config=c)
def source_receipt():
    return {"base":str(BASE),"base_manifest_sha256":digest(BASE/"SHA256SUMS"),"flags":{k:os.environ.get(k) for k in FLAGS},"python":sys.version,"python_executable":sys.executable,"cpu_affinity":sorted(os.sched_getaffinity(0))}
def data_fingerprint(out,dataset,train,test,device):
    import torch,torchvision
    counts=(60000 if dataset=="mnist" else 50000,10000)
    require((len(train),len(test))==counts,"dataset size")
    if dataset=="mnist":
        from server_check import RAW
        raw=DATA/"MNIST/raw"
        files={name:digest(raw/name) for name in RAW}
        require(files==RAW,"MNIST raw file fingerprint mismatch")
    else:
        raw=DATA/"cifar-10-batches-py"
        files={name:digest(raw/name) for name in ["data_batch_1","data_batch_2","data_batch_3","data_batch_4","data_batch_5","test_batch","batches.meta"]}
    d=torch.device(device); require(d.type in ("cuda","cpu"),"unsupported device")
    info=dict(dataset=dataset,root=str(raw),raw_sha256=files,train=len(train),test=len(test),torch=torch.__version__,torchvision=torchvision.__version__,device=device,**source_receipt())
    if d.type=="cuda":
        require(torch.cuda.is_available(),"CUDA unavailable; no silent CPU fallback")
        idx=d.index if d.index is not None else 0
        free,total=torch.cuda.mem_get_info(idx);require(free>=4*2**30,"less than 4 GiB GPU free; wait for prior run")
        info.update(gpu=torch.cuda.get_device_name(idx),free_MiB=free//2**20,total_MiB=total//2**20)
    dump(out/"environment.json",info)
def make_archive(out,target):
    # Only public output files and source references; never temporary role dirs.
    files=sorted(p for p in out.rglob("*") if p.is_file() and p!=out/"SHA256SUMS")
    manifest=out/"SHA256SUMS"
    manifest.write_text("".join(f"{digest(p)}  {p.relative_to(out).as_posix()}\n" for p in files))
    target.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(target,"x",zipfile.ZIP_DEFLATED) as z:
        for p in files+[manifest]:z.write(p,p.relative_to(out).as_posix())
    Path(str(target)+".sha256").write_text(f"{digest(target)}  {target.name}\n")
    return str(target)
