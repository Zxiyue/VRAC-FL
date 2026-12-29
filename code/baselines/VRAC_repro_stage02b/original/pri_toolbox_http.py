"""Stage 02: PriVeriFL-A/B loopback HTTP integration, no simulated PHE."""
from __future__ import annotations
import argparse, contextlib, csv, datetime, hashlib, json, math, multiprocessing as mp
import os, secrets, shutil, subprocess, sys, tempfile, threading, time, traceback, uuid, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import numpy as np
import fair_http as fh
import pri_packing as pp
import paper_repro_crypto as op
from paper_pri import P256Hash
from paper_common import quant
from vrac.auth import canonical, new_signer, public_pem, sign, verify
from vrac.records import model_hash
from evidence import check

# fh.HTTP.call uses this module-global table in every child process.
fh.EDGES = tuple(dict.fromkeys((*fh.EDGES, "CLIENT->CLIENT")))
BASE = Path(fh.__file__).resolve().parent
HERE = Path(__file__).resolve().parent
JAR_SHA = "db9ae61606acd4960df22f0fd7e17d6f5a5b169fd0c635a7b5caa7c8d6417bb1"
BRIDGE_SHA = "8ca4126e1923316204f5c950f13073be2bbc673e5464f1573cfb3cf87e13524b"

def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def dump(p,x): Path(p).write_text(json.dumps(x,indent=2,ensure_ascii=False)+"\n")
def payload_hash(x): return hashlib.sha256(canonical(x)).hexdigest()

class JavaActor:
    def __init__(self, cp, role, key):
        self.p = subprocess.Popen(["java","-cp",cp,"ToolboxBridge","serve",role,str(key)],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
        try:
            line=self.p.stdout.readline().strip()
            check(line.startswith("READY "), "Java actor startup failure")
            self.n=int(line.split()[1])
        except BaseException:
            self.close()
            raise
    def call(self,*items):
        self.p.stdin.write(" ".join(map(str,items))+"\n"); self.p.stdin.flush()
        line=self.p.stdout.readline().strip()
        check(line.startswith("OK "), "Java operation rejected: "+str(items[0]))
        return line[3:]
    def close(self):
        if self.p.poll() is None:
            self.p.stdin.close()
            try: self.p.wait(timeout=4)
            except subprocess.TimeoutExpired: self.p.kill();self.p.wait()
        self.p.stdout.close()

def actor_process(factory,cfg,role,counter,width,token,ready):
    api=None
    try:
        api=factory(cfg,fh.HTTP(role,counter,width,token))
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args): pass
            def do_POST(self):
                try:
                    check(self.headers.get("X-Run-Token")==token,"bad run token")
                    length=int(self.headers["Content-Length"])
                    check(0<length<=fh.MAX,"bad body length")
                    msg=fh.wire_decode(self.rfile.read(length),width)
                    raw=fh.wire_encode(dict(ok=True,value=api.post(self.path,msg)),width)
                except Exception as e:
                    # Only allow-listed public error labels; no local updates/keys in logs.
                    safe={"homomorphic hash mismatch","invalid signatures","invalid active set",
                          "wrong model context","bad share context","below threshold"}
                    reason=str(e) if str(e) in safe else type(e).__name__
                    raw=fh.wire_encode(dict(ok=False,error=reason),width)
                self.send_response(200); self.send_header("Content-Length",str(len(raw)))
                self.end_headers(); self.wfile.write(raw)
        with ThreadingHTTPServer(("127.0.0.1",0),Handler) as srv:
            ready.send(dict(url="http://127.0.0.1:"+str(srv.server_port),pid=os.getpid(),java_pid=api.java.p.pid))
            ready.close();srv.serve_forever()
    except BaseException:
        with contextlib.suppress(Exception):ready.send(dict(error="actor startup failed"))
        raise
    finally:
        if api: api.java.close()

def unpack_weighted(plain,d,pack,W,n):
    l,s,rho=pack
    u=W*((1<<l)-1);check(u<1<<s,"weighted carry exceeds slot")
    check(len(plain)==math.ceil(d/rho),"wrong block count")
    out=[]
    for p in plain:
        p=int(p);check(0<=p<n,"bad decrypted residue")
        count=min(rho,d-len(out))
        for _ in range(count):
            slot=p&((1<<s)-1);check(slot<=u,"bad weighted slot")
            out.append(op.twos_to_signed(slot,l));p>>=s
        check(p==0,"nonzero unused slot")
    check(len(out)==d and all(abs(x)<=pp.A_MAX*W for x in out),"bad sensitive sum")
    return out

class Client:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.http=http;self.i=cfg["i"];self.ids=sorted(cfg["weights"])
        self.weights=cfg["weights"];self.mode=cfg["mode"];self.t=cfg["t"]
        self.d=cfg["d"];self.pack=cfg["pack"];self.r=0;self.model=None;self.data=None
        self.java=JavaActor(cfg["cp"],self.mode,cfg["key"])
        check(self.java.n==cfg["n"],"modulus mismatch")
        self.signer=new_signer();self.hh=P256Hash(self.d)
        self.lock=threading.Lock();self.packet=None;self.inbox={};self.pubkeys={}
    def train(self):
        start=time.perf_counter()
        if "fixture" in self.cfg: local=self.cfg["fixture"]
        else:
            import torch
            from torch.utils.data import Subset
            from vrac import fl
            from vrac.legacy_execution import round_client_seed
            torch.set_num_threads(1)
            if self.data is None:self.data=fl.dataset("mnist",self.cfg["data"],False)[0]
            model=fl.make_tinycnn();fl.restore(model,self.model)
            model=fl.local_train(model,Subset(self.data,self.cfg["part"]),epochs=1,batch_size=32,
                lr=.15,seed=round_client_seed(2026,self.r,self.i,"reference_v5"),device=self.cfg["device"])
            local=fl.vector(model)
        return local,time.perf_counter()-start
    def validate(self,b):
        check(b["r"]==self.r and b["Z"]==[1]*len(self.ids)
            and b["n"]==sum(self.weights.values()),"invalid active set")
        check(len(b["proofs"])==len(self.ids),"invalid signatures")
        for i,p in zip(self.ids,b["proofs"],strict=True):
            h,w=p["hash"],p["weight"]
            check((h["i"],h["r"])==(i,self.r) and w==dict(i=i,r=self.r,n=self.weights[i])
                and verify(self.pubkeys[i],h,p["sig_h"]) and verify(self.pubkeys[i],w,p["sig_n"]),"invalid signatures")
        check(len(b["A"])==math.ceil(self.d/self.pack[-1]) and all(
            0<int(c)<self.java.n**2 and math.gcd(int(c),self.java.n)==1 for c in b["A"]),"bad aggregate ciphertext")
        check(len(b["MB"])==self.d and all(type(v)==int and abs(v)<=self.cfg["bound"]*pp.SCALE*b["n"] for v in b["MB"]),"bad nonsensitive result")
    def finalize(self,plain):
        b=self.packet; a=unpack_weighted(plain,self.d,self.pack,b["n"],self.java.n)
        x=pp.merge(a,b["MB"])
        check(self.hh.verify(x,b["proofs"]),"homomorphic hash mismatch")
        self.model=(np.asarray(x,dtype=float)/(pp.SCALE*b["n"])).tolist()
        self.packet=None;self.inbox={}
        return model_hash(self.model)
    def post(self,path,x):
        if path=="/pub":return public_pem(self.signer)
        if path=="/configure":self.pubkeys={int(i):v for i,v in x["pubs"].items()};return True
        if path=="/snapshot":return self.model
        if path=="/shutdown":
            self.java.close();return True
        if path=="/train":
            check(x["r"]==self.r+1 and self.packet is None,"wrong model context")
            if "model" in x:self.model=x["model"]
            check(self.model is not None and model_hash(self.model)==x["hash"],"wrong model context")
            self.r=x["r"];v,train_s=self.train();started=time.perf_counter()
            q=quant(v,self.d,pp.SCALE,self.cfg["bound"]);a,b=pp.split(q.astype(object))
            blocks=op.pack_vector_signed(a,*self.pack)
            enc=[self.java.call("ENC",m) for m in blocks]
            aad=dict(i=self.i,r=self.r)
            token=op.aesgcm_encrypt_json(self.cfg["aes"],b.tolist(),aad).to_dict()
            h=dict(**aad,h=self.hh.digest(q));w=dict(**aad,n=self.weights[self.i])
            rec=dict(**aad,A=enc,B=token,proof=dict(hash=h,sig_h=sign(self.signer,h),weight=w,sig_n=sign(self.signer,w)))
            return dict(record=rec,train_s=train_s,crypto_s=time.perf_counter()-started)
        if path=="/aggregate":
            started=time.perf_counter();check(self.packet is None,"wrong model context")
            b=x["packet"];self.validate(b);self.packet=b;self.tag=payload_hash(b)
            if self.mode=="A":
                h=self.finalize([self.java.call("DEC",c) for c in b["A"]])
                return dict(hash=h,verify_s=time.perf_counter()-started)
            own=[]
            for c in b["A"]:
                sid,val=self.java.call("SHARE",c).split(":");check(int(sid)==self.i,"wrong share identity");own.append(val)
            with self.lock: self.inbox={self.i:own}
            return dict(partial_s=time.perf_counter()-started)
        if path=="/receive_share":
            check(self.mode=="B" and self.packet is not None,"bad share context")
            i=x["i"]; vals=x["A"]
            check(x["r"]==self.r and x["tag"]==self.tag and i in self.ids and i!=self.i
                and len(vals)==len(self.packet["A"]) and all(0<int(v)<self.java.n**2
                and math.gcd(int(v),self.java.n)==1 for v in vals),"bad share context")
            with self.lock:
                check(i not in self.inbox,"bad share context");self.inbox[i]=vals
            return True
        if path=="/exchange":
            check(self.mode=="B" and self.packet is not None and x["r"]==self.r,"bad share context")
            start=time.perf_counter();urls={int(i):v for i,v in x["urls"].items()}
            check(sorted(urls)==self.ids,"invalid active set")
            others={i:u for i,u in urls.items() if i!=self.i}
            msg=dict(i=self.i,r=self.r,tag=self.tag,A=self.inbox[self.i])
            self.http.many(others,"CLIENT","/receive_share",{i:msg for i in others})
            return dict(exchange_s=time.perf_counter()-start,sent=len(others))
        if path=="/finish":
            check(self.mode=="B" and self.packet is not None and x["r"]==self.r,"bad share context")
            start=time.perf_counter()
            check(len(self.inbox)>=self.t,"below threshold")
            check(sorted(self.inbox)==self.ids,"incomplete all-online share exchange")
            # Each recipient uses its own share and t-1 distinct received shares.
            use=[self.i]+[i for i in self.ids if i!=self.i][:self.t-1]
            plain=[self.java.call("COMBINE",*(f"{i}:{self.inbox[i][j]}" for i in use))
                   for j in range(len(self.packet["A"]))]
            h=self.finalize(plain)
            return dict(hash=h,verify_s=time.perf_counter()-start,consumed=len(use))
        raise ValueError("unknown client route")

class Server:
    def __init__(self,cfg,http):
        self.cfg=cfg;self.http=http;self.ids=sorted(cfg["weights"]);self.mode=cfg["mode"]
        self.java=JavaActor(cfg["cp"],"public",cfg["key"]);self.model=cfg["initial"]
        check(self.java.n==cfg["n"],"modulus mismatch")
        self.hash=model_hash(self.model);self.r=0
    def post(self,path,x):
        if path=="/shutdown":self.java.close();return True
        check(path=="/round" and x["r"]==self.r+1,"wrong model context");self.r=x["r"]
        urls={int(i):v for i,v in x["urls"].items()};check(sorted(urls)==self.ids,"invalid active set")
        def send(path,msg):return self.http.many(urls,"CLIENT",path,{i:msg for i in self.ids})
        phases={};started=time.perf_counter()
        def stamp(label):
            nonlocal started
            now=time.perf_counter();phases[label]=now-started;started=now
        ctx=dict(r=self.r,hash=self.hash)
        if self.r==1:ctx["model"]=self.model
        rec=send("/train",ctx);stamp("parallel_train_upload_s")
        parts=[];proofs=[];ws=[];bs=np.zeros(self.cfg["d"],dtype=object)
        for i in self.ids:
            z=rec[i]["record"];p=z["proof"];w=p["weight"]["n"]
            check(z["i"]==i and z["r"]==self.r and w==self.cfg["weights"][i],"bad upload")
            a=z["A"]
            check(len(a)==math.ceil(self.cfg["d"]/self.cfg["pack"][-1]) and all(
                0<int(c)<self.java.n**2 and math.gcd(int(c),self.java.n)==1 for c in a),"bad ciphertext")
            b=op.aesgcm_decrypt_json(self.cfg["aes"][i],z["B"],dict(i=i,r=self.r))
            check(len(b)==self.cfg["d"] and all(pp.valid_b(v,self.cfg["bound"]) for v in b),"bad nonsensitive digits")
            bs+=np.asarray(b,dtype=object)*w;parts.append(a);ws.append(w);proofs.append(p)
        agg=[]
        for col in zip(*parts,strict=True):
            cs=[self.java.call("MUL",c,w) for c,w in zip(col,ws,strict=True)]
            c=cs[0]
            for y in cs[1:]:c=self.java.call("ADD",c,y)
            agg.append(c)
        packet=dict(r=self.r,Z=[1]*len(self.ids),A=agg,MB=bs.tolist(),n=sum(ws),proofs=proofs)
        stamp("aggregate_s")
        if x.get("tamper"):packet["MB"][0]+=1
        timings={i:{k:rec[i][k] for k in ("train_s","crypto_s")} for i in self.ids}
        result=send("/aggregate",dict(packet=packet));stamp("parallel_aggregate_broadcast_s")
        share_messages=0
        if self.mode=="B":
            for i in self.ids:timings[i].update(result[i])
            ex=send("/exchange",dict(r=self.r,urls=urls));stamp("parallel_share_exchange_s")
            share_messages=sum(v["sent"] for v in ex.values())
            check(share_messages==len(self.ids)*(len(self.ids)-1),"incomplete broadcast")
            for i in self.ids:timings[i].update(ex[i])
            result=send("/finish",dict(r=self.r));stamp("parallel_combine_verify_s")
        hashes={z["hash"] for z in result.values()};check(len(hashes)==1,"model mismatch")
        self.hash=next(iter(hashes));self.model=None
        for i in self.ids:timings[i]["verify_s"]=result[i]["verify_s"]
        return dict(hash=self.hash,phases=phases,client_stage_times=timings,uploads=len(self.ids),
            verified_clients=len(result),share_messages=share_messages)

class Runner:
    def __init__(self,args,initial,parts,fixture=None):
        self.args=args;self.initial=initial;self.parts=parts;self.fixture=fixture
        self.weights={i:len(v) for i,v in parts.items()};self.ctx=mp.get_context("spawn")
        self.count=self.ctx.Array("Q",len(fh.EDGES));self.token=secrets.token_hex(32)
        self.procs=[];self.actors=[];self.control=None
    def spawn(self,factory,cfg,role):
        receiver,sender=self.ctx.Pipe(False)
        p=self.ctx.Process(target=actor_process,args=(factory,cfg,role,self.count,self.width,self.token,sender))
        p.start();sender.close();self.procs.append(p)
        try:
            check(receiver.poll(300),"actor startup timeout");v=receiver.recv();check("url" in v,"actor startup failure")
        finally:receiver.close()
        self.actors.append((role,v));return v
    def __enter__(self):
        start=time.perf_counter();self.tmp=tempfile.TemporaryDirectory(prefix="pri-http-")
        try:
            root=Path(self.tmp.name);jar=Path(self.args.toolbox)/"paillier-2048.jar";bridge=Path(self.args.toolbox)/"ToolboxBridge.java"
            check(sha(jar)==JAR_SHA and sha(bridge)==BRIDGE_SHA,"Toolbox not the validated build")
            subprocess.run(["javac","--release","11","-cp",str(jar),"-d",str(root),str(bridge)],check=True)
            cp=os.pathsep.join([str(root),str(jar.resolve())]);keys=root/"keys"
            print("Starting 2048-bit Toolbox key generation, mode",self.args.mode,flush=True)
            s=time.perf_counter()
            subprocess.run(["java","-cp",cp,"ToolboxBridge","keygen",self.args.mode,"2048","5","3",str(keys)],check=True)
            self.keygen_s=time.perf_counter()-s
            print("Key generation complete:",self.keygen_s,"s",flush=True)
            self.n=int((keys/"public.bin").read_text().splitlines()[1]);check(self.n.bit_length()==2048,"bad bit width")
            self.width=((self.n**2).bit_length()+7)//8;self.packing=pp.parameters(self.n,list(self.weights.values()))
            self.control=fh.HTTP("CS",self.count,self.width,self.token)
            common=dict(mode=self.args.mode,t=3,n=self.n,weights=self.weights,d=len(self.initial),pack=self.packing.tuple(),cp=cp,bound=100)
            aes={i:secrets.token_bytes(32) for i in self.parts}
            self.clients={}
            for i,part in self.parts.items():
                self.clients[i]=self.spawn(Client,dict(**common,i=i,part=part,data=self.args.data,device=self.args.device,
                    key=str(keys/f"client-{i}.bin"),aes=aes[i],**({"fixture":self.fixture[i]} if self.fixture is not None else {})),"CLIENT")
            self.urls={i:v["url"] for i,v in self.clients.items()}
            pubs={i:self.control.call(u,"CLIENT","/pub",{},measure=False) for i,u in self.urls.items()}
            for u in self.urls.values():self.control.call(u,"CLIENT","/configure",dict(pubs=pubs),measure=False)
            self.server=self.spawn(Server,dict(**common,key=str(keys/"public.bin"),initial=self.initial,aes=aes),"CS")
            shutil.rmtree(keys);self.setup_s=time.perf_counter()-start
            return self
        except BaseException:self.close();raise
    def run(self,r,tamper=False):
        with self.count.get_lock():self.count[:]=[0]*len(fh.EDGES)
        start=time.perf_counter()
        res=self.control.call(self.server["url"],"CS","/round",dict(r=r,urls=self.urls,tamper=tamper),measure=False)
        wall=time.perf_counter()-start;by=dict(zip(fh.EDGES,map(int,self.count[:])))
        self.model=self.control.call(self.urls[1],"CLIENT","/snapshot",{},measure=False)
        check(model_hash(self.model)==res["hash"],"finalized model mismatch")
        check((by["CLIENT->CLIENT"]>0)==(self.args.mode=="B"),"peer traffic mismatch")
        return dict(**res,wall_clock_s=wall,online_wall_s=wall,http_bytes=sum(by.values()),http_MiB=sum(by.values())/2**20,
            bytes_by_direction=by)
    def close(self):
        if self.control:
            for role,v in reversed(self.actors):
                with contextlib.suppress(Exception):self.control.call(v["url"],role,"/shutdown",{},measure=False)
        for p in self.procs:
            if p.is_alive():p.terminate()
        for p in self.procs:
            p.join(5)
            if p.is_alive():p.kill();p.join()
        if hasattr(self,"tmp"):self.tmp.cleanup()
    def __exit__(self,*exc):self.close()

def main():
    p=argparse.ArgumentParser()
    p.add_argument("mode",choices=["A","B"]);p.add_argument("--kind",choices=["iid","noniid"],default="iid")
    p.add_argument("--rounds",type=int,default=1);p.add_argument("--device",default="cuda:0")
    p.add_argument("--data",default="/root/VRAC/data");p.add_argument("--toolbox",required=True)
    p.add_argument("--fixture",action="store_true");p.add_argument("--tamper",action="store_true")
    p.add_argument("--home",default="/root/VRAC")
    args=p.parse_args();check(args.rounds>=1 and (not args.tamper or args.fixture and args.rounds==1),"invalid run")
    os.umask(0o077)
    tag="pri_"+args.mode+"_"+args.kind+"_"+datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ_")+uuid.uuid4().hex[:8]
    out=Path(args.home)/"outputs/repro_stage02"/tag;out.mkdir(parents=True)
    status="FAIL";started=time.perf_counter()
    try:
        dump(out/"config.json",dict(**vars(args),scope="loopback HTTP bodies, no independent public audit; original full-model weighted aggregation, 5 clients; trusted bootstrap excluded; ECDSA/AES-GCM/PyCryptodome P256 adapter; no DKG"))
        source=[HERE/"pri_toolbox_http.py",BASE/"SHA256SUMS",BASE/"fair_http.py",BASE/"paper_pri.py",BASE/"pri_packing.py",BASE/"paper_repro_crypto.py",Path(args.toolbox)/"ToolboxBridge.java",Path(args.toolbox)/"paillier-2048.jar"]
        dump(out/"source.json",{str(f):sha(f) for f in source})
        fixture=None
        if args.fixture:
            initial=[0.0]*9;parts={i:list(range(12000)) for i in range(1,6)}
            fixture={i:[(-1)**(i+j)*(i+j)/100 for j in range(9)] for i in parts}
        else:
            from assets33 import load
            from vrac import fl
            initial=load("initial");parts={int(i):p for i,p in load(args.kind).items()}
            train,test=fl.dataset("mnist",args.data,False);model=fl.make_tinycnn()
            check(sorted(j for v in parts.values() for j in v)==list(range(len(train))),"partition mismatch")
            dump(out/"dataset.json",dict(train_sha256=hashlib.sha256(train.data.numpy().tobytes()).hexdigest(),test_sha256=hashlib.sha256(test.data.numpy().tobytes()).hexdigest()))
        dump(out/"model_0.json",initial);dump(out/"partition.json",parts)
        with Runner(args,initial,parts,fixture) as run:
            dump(out/"setup.json",dict(setup_s=run.setup_s,keygen_s=run.keygen_s,packing=run.packing.evidence(),
                client_pids={i:v["pid"] for i,v in run.clients.items()},server_pid=run.server["pid"],client_java_pids={i:v["java_pid"] for i,v in run.clients.items()},server_java_pid=run.server["java_pid"],jar_sha256=JAR_SHA))
            for r in range(1,args.rounds+1):
                if args.tamper:
                    try:run.run(r,tamper=True)
                    except ValueError as e:
                        check(str(e)=="homomorphic hash mismatch","unexpected rejection: "+str(e))
                        dump(out/"tamper.json",dict(status="PASS",reason=str(e)));break
                    raise AssertionError("tampered aggregation accepted")
                a=run.run(r);check(a["verified_clients"]==5 and a["uploads"]==5,"incomplete round")
                if fixture is not None:
                    expected=np.mean([np.rint(np.asarray(v)*pp.SCALE)/pp.SCALE for v in fixture.values()],axis=0)
                    check(np.max(np.abs(np.asarray(run.model)-expected))<1e-12,"fixture oracle mismatch")
                    metrics=dict(test_accuracy=None,test_loss=None)
                else:
                    fl.restore(model,run.model);metrics=fl.evaluate(model,test,device=args.device);model.cpu()
                dump(out/f"detail_{r}.json",a);dump(out/f"model_{r}.json",run.model)
                by=a["bytes_by_direction"]; rec=dict(round=r,mode=args.mode,kind=args.kind,fixture=args.fixture,
                    wall_clock_s=a["wall_clock_s"],http_bytes=a["http_bytes"],http_MiB=a["http_MiB"],
                    cs_tx_bytes=by["CS->CLIENT"],cs_rx_bytes=by["CLIENT->CS"],peer_http_bytes=by["CLIENT->CLIENT"],
                    client_tx_bytes=by["CLIENT->CS"]+by["CLIENT->CLIENT"],client_rx_bytes=by["CS->CLIENT"]+by["CLIENT->CLIENT"],
                    share_messages=a["share_messages"],accuracy_pct=metrics["test_accuracy"],loss=metrics["test_loss"],model_sha256=a["hash"])
                f=out/"rounds.csv"
                with f.open("a",newline="") as fp:
                    writer=csv.DictWriter(fp,fieldnames=list(rec))
                    if r==1:writer.writeheader()
                    writer.writerow(rec)
                print(rec,flush=True)
        status="PASS"
    finally:
        dump(out/"status.json",dict(status=status,elapsed_s=time.perf_counter()-started))
        dest=Path(args.home)/"exports/experiment_packages";dest.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(dest/(tag+".zip"),"x",zipfile.ZIP_DEFLATED) as z:
            for f in sorted(out.rglob("*")):
                if f.is_file():z.write(f,f.relative_to(out))
            z.write(HERE/"pri_toolbox_http.py","source/pri_toolbox_http.py")
        print(status,dest/(tag+".zip"),flush=True)

if __name__=="__main__":main()
