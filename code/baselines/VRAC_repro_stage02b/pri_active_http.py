"""Stage 02B: controlled single-round dynamic participation diagnostic; TD only."""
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
from active_policy import roster, validate_packet, recovery_ids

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
                          "wrong model context","bad share context","below threshold","incomplete exchange"}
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
        active=validate_packet(self.ids,self.weights,self.i,self.r,b)
        for i,p in zip(active,b["proofs"],strict=True):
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
            b=x["packet"];self.validate(b)
            active=[i for i,z in zip(self.ids,b["Z"]) if z]
            self.decryptors=roster(active,x["decryptors"])
            check(self.i in self.decryptors,"invalid active set")
            self.packet=b;self.tag=payload_hash(b)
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
            check(x["r"]==self.r and x["tag"]==self.tag and i in self.decryptors and i!=self.i
                and len(vals)==len(self.packet["A"]) and all(0<int(v)<self.java.n**2
                and math.gcd(int(v),self.java.n)==1 for v in vals),"bad share context")
            with self.lock:
                check(i not in self.inbox,"bad share context");self.inbox[i]=vals
            return True
        if path=="/exchange":
            check(self.mode=="B" and self.packet is not None and x["r"]==self.r,"bad share context")
            start=time.perf_counter();urls={int(i):v for i,v in x["urls"].items()}
            check(sorted(urls)==self.decryptors,"invalid active set")
            others={i:u for i,u in urls.items() if i!=self.i}
            msg=dict(i=self.i,r=self.r,tag=self.tag,A=self.inbox[self.i])
            self.http.many(others,"CLIENT","/receive_share",{i:msg for i in others})
            return dict(exchange_s=time.perf_counter()-start,sent=len(others))
        if path=="/finish":
            check(self.mode=="B" and self.packet is not None and x["r"]==self.r,"bad share context")
            start=time.perf_counter()
            use=recovery_ids(self.decryptors,self.i,self.inbox,self.t)
            plain=[self.java.call("COMBINE",*(f"{i}:{self.inbox[i][j]}" for i in use))
                   for j in range(len(self.packet["A"]))]
            h=self.finalize(plain)
            return dict(hash=h,verify_s=time.perf_counter()-start,consumed=len(use),used_ids=use)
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
        active=roster(self.ids,x["uploaders"])
        decryptors=roster(active,x["decryptors"])
        check(self.mode=="B" or decryptors==active,"invalid active set")
        def send(path,msg,who):
            return self.http.many({i:urls[i] for i in who},"CLIENT",path,{i:msg for i in who})
        phases={};started=time.perf_counter()
        def stamp(label):
            nonlocal started
            now=time.perf_counter();phases[label]=now-started;started=now
        ctx=dict(r=self.r,hash=self.hash)
        if self.r==1:ctx["model"]=self.model
        rec=send("/train",ctx,active);stamp("parallel_train_upload_s")
        parts=[];proofs=[];ws=[];bs=np.zeros(self.cfg["d"],dtype=object)
        for i in active:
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
        packet=dict(r=self.r,Z=[int(i in active) for i in self.ids],A=agg,MB=bs.tolist(),n=sum(ws),proofs=proofs)
        stamp("aggregate_s")
        case=x["case"]
        if case=="tamper_mb":packet["MB"][0]+=1
        elif case=="tamper_n":packet["n"]+=1
        elif case=="tamper_z":packet["Z"][active[-1]-1]=0
        timings={i:{k:rec[i][k] for k in ("train_s","crypto_s")} for i in active}
        result=send("/aggregate",dict(packet=packet,decryptors=decryptors),decryptors);stamp("parallel_aggregate_broadcast_s")
        share_messages=0
        if self.mode=="B":
            for i in decryptors:timings[i].update(result[i])
            ex=send("/exchange",dict(r=self.r,urls={i:urls[i] for i in decryptors}),decryptors);stamp("parallel_share_exchange_s")
            share_messages=sum(v["sent"] for v in ex.values())
            check(share_messages==len(decryptors)*(len(decryptors)-1),"incomplete broadcast")
            for i in decryptors:timings[i].update(ex[i])
            # Every available recipient uses at least the threshold; a below-threshold
            # fixture actually exchanges its available shares before being rejected.
            result=send("/finish",dict(r=self.r),decryptors);stamp("parallel_combine_verify_s")
        hashes={z["hash"] for z in result.values()};check(len(hashes)==1,"model mismatch")
        self.hash=next(iter(hashes));self.model=None
        for i in decryptors:timings[i]["verify_s"]=result[i]["verify_s"]
        return dict(hash=self.hash,phases=phases,client_stage_times=timings,uploads=len(active),
            uploaders=active,decryptors=decryptors,active_vector=packet["Z"],denominator=packet["n"],
            verified_clients=len(result),share_messages=share_messages,
            combined_ids={i:v.get("used_ids",[]) for i,v in result.items()})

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
    def run(self,r,uploaders,decryptors,case):
        with self.count.get_lock():self.count[:]=[0]*len(fh.EDGES)
        start=time.perf_counter()
        res=self.control.call(self.server["url"],"CS","/round",dict(r=r,urls=self.urls,uploaders=uploaders,decryptors=decryptors,case=case),measure=False)
        wall=time.perf_counter()-start;by=dict(zip(fh.EDGES,map(int,self.count[:])))
        self.model=self.control.call(self.urls[decryptors[0]],"CLIENT","/snapshot",{},measure=False)
        check(model_hash(self.model)==res["hash"],"finalized model mismatch")
        # External, unmetered diagnostic snapshots; no plaintext handed to CS.
        for i in decryptors:
            check(model_hash(self.control.call(self.urls[i],"CLIENT","/snapshot",{},measure=False))==res["hash"],"recipient model mismatch")
        for i in set(uploaders)-set(decryptors):
            check(model_hash(self.control.call(self.urls[i],"CLIENT","/snapshot",{},measure=False))==model_hash(self.initial),"offline recipient advanced")
        for i in set(self.urls)-set(uploaders):
            check(self.control.call(self.urls[i],"CLIENT","/snapshot",{},measure=False) is None,"excluded client unexpectedly trained")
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

CASES={
    "A_all": ("A",[1,2,3,4,5],[1,2,3,4,5],None),
    "A_missing_upload": ("A",[1,3,5],[1,3,5],None),
    "B_all": ("B",[1,2,3,4,5],[1,2,3,4,5],None),
    "B_missing_upload": ("B",[1,3,5],[1,3,5],None),
    "B_missing_share": ("B",[1,2,3,4,5],[2,4,5],None),
    "B_below_threshold": ("B",[1,2,3,4,5],[2,5],"below threshold"),
    "A_tamper_n": ("A",[1,3,5],[1,3,5],"invalid active set"),
    "B_tamper_z": ("B",[1,3,5],[1,3,5],"invalid active set"),
    "B_tamper_mb": ("B",[1,3,5],[1,3,5],"homomorphic hash mismatch"),
}

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--case",choices=CASES,required=True)
    p.add_argument("--toolbox",required=True)
    p.add_argument("--home",default="/root/VRAC")
    args=p.parse_args();args.mode,active,decryptors,expected_rejection=CASES[args.case]
    args.data="unused-fixture";args.device="cpu"
    os.umask(0o077)
    tag="pri02b_"+args.case+"_"+datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ_")+uuid.uuid4().hex[:8]
    out=Path(args.home)/"outputs/repro_stage02b"/tag;out.mkdir(parents=True)
    status="FAIL";started=time.perf_counter()
    try:
        # Fixture-only, deliberately spans >2 slots and has unequal weights.
        d=101;initial=[0.0]*d;weights={1:7000,2:9000,3:11000,4:15000,5:18000}
        parts={i:range(n) for i,n in weights.items()}
        ints={i:[(-1)**(i+j)*((100003*i+987654*j)%99000000+1) for j in range(d)] for i in weights}
        fixture={i:[v/pp.SCALE for v in q] for i,q in ints.items()}
        oracle=[sum(weights[i]*ints[i][j] for i in active)/(pp.SCALE*sum(weights[i] for i in active)) for j in range(d)]
        tamper=args.case.split("_",1)[1]
        dump(out/"config.json",dict(case=args.case,mode=args.mode,scope="controlled single round; no FL; no DKG",
            modulus_bits=2048,threshold=3,dimension=d,weights=weights,uploaders=active,decryptors=decryptors,expected_rejection=expected_rejection))
        source=[HERE/"pri_active_http.py",HERE/"active_policy.py",HERE/"original/pri_toolbox_http.py",BASE/"SHA256SUMS",
                BASE/"fair_http.py",BASE/"paper_pri.py",BASE/"pri_packing.py",BASE/"paper_repro_crypto.py",
                Path(args.toolbox)/"ToolboxBridge.java",Path(args.toolbox)/"paillier-2048.jar"]
        dump(out/"source.json",{str(f):sha(f) for f in source})
        with Runner(args,initial,parts,fixture) as run:
            dump(out/"setup.json",dict(setup_s=run.setup_s,keygen_s=run.keygen_s,packing=run.packing.evidence(),
                client_pids={i:v["pid"] for i,v in run.clients.items()},server_pid=run.server["pid"],
                client_java_pids={i:v["java_pid"] for i,v in run.clients.items()},server_java_pid=run.server["java_pid"],jar_sha256=JAR_SHA))
            if expected_rejection:
                try:run.run(1,active,decryptors,tamper)
                except ValueError as e:
                    check(str(e)==expected_rejection,"unexpected rejection: "+str(e))
                    # From the diagnostic controller only: every would-be uploader
                    # must still have its initial model. No candidate is published.
                    for i in active:
                        model=run.control.call(run.urls[i],"CLIENT","/snapshot",{},measure=False)
                        check(model is not None and model_hash(model)==model_hash(initial),"rejected round changed model")
                    by=dict(zip(fh.EDGES,map(int,run.count[:])))
                    if args.case=="B_below_threshold":check(by["CLIENT->CLIENT"]>0,"no real peer exchange")
                    dump(out/"gate.json",dict(status="PASS",rejected=True,reason=str(e),unchanged_model=True,bytes_by_direction=by))
                else:raise AssertionError("invalid case accepted")
            else:
                a=run.run(1,active,decryptors,tamper)
                check(a["verified_clients"]==len(decryptors) and a["uploads"]==len(active),"wrong roster")
                check(a["denominator"]==sum(weights[i] for i in active),"wrong denominator")
                check(a["share_messages"]==(len(decryptors)*(len(decryptors)-1) if args.mode=="B" else 0),"wrong number of peer messages")
                if args.mode=="B":
                    for i,used in a["combined_ids"].items():
                        check(len(used)==3 and len(set(used))==3 and int(i) in used and set(used)<=set(decryptors),"wrong recovery subset")
                err=float(np.max(np.abs(np.asarray(run.model)-np.asarray(oracle))))
                check(err<1e-12,"fixture oracle mismatch")
                dump(out/"detail.json",a)
                dump(out/"gate.json",dict(status="PASS",rejected=False,oracle_max_abs_error=err,
                    model_sha256=a["hash"],recipient_hashes_equal=True,uploads=a["uploads"],verified_clients=a["verified_clients"],
                    share_messages=a["share_messages"],combined_ids=a["combined_ids"]))
        print("Gate:",(out/"gate.json").read_text().strip(),flush=True)
        status="PASS"
    finally:
        dump(out/"status.json",dict(status=status,elapsed_s=time.perf_counter()-started))
        dest=Path(args.home)/"exports/experiment_packages";dest.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(dest/(tag+".zip"),"x",zipfile.ZIP_DEFLATED) as z:
            for f in sorted(out.rglob("*")):
                if f.is_file():z.write(f,f.relative_to(out))
            for path in ("pri_active_http.py","active_policy.py","original/pri_toolbox_http.py"):
                z.write(HERE/path,"source/"+path)
        print(status,dest/(tag+".zip"),flush=True)

if __name__=="__main__":main()
