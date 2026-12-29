"""Matched MNIST IID FedAvg on the frozen VRAC v39_ext training backbone."""
import argparse, math, shutil, sys
import numpy as np
from common import *
from reference import historical, REF, PIN
from vrac import fl
from vrac.records import model_hash
from fair_http import Client,Runner
from evidence import traffic_roles
from assets33 import load as load_asset

def preflight(out,model,device):
    import torch
    torch.set_num_threads(1)
    src=historical(model)
    train,test=fl.dataset("mnist",str(DATA),False)
    data_fingerprint(out,"mnist",train,test,device)
    env=load(out/"environment.json")
    require(env["raw_sha256"]==src["environment"]["raw_sha256"],"raw MNIST differs from VRAC")
    require({int(k):v for k,v in load_asset("iid").items()}==src["parts"],"ordered frozen IID asset differs")
    m=fl.make_model("mnist",model)
    require(len(fl.vector(m))==len(src["initial"]),"model architecture/dimension mismatch")
    fl.restore(m,src["initial"])
    require(model_hash(fl.vector(m))==PIN[model][3],"restored initial does not match VRAC")
    env.update(original_torch=src["environment"]["torch"],original_torchvision=src["environment"]["torchvision"],original_gpu=src["environment"]["gpu"],cuda_build=torch.version.cuda, same_torch_versions=(env["torch"]==src["environment"]["torch"] and env["torchvision"]==src["environment"]["torchvision"]))
    dump(out/"environment.json",env)
    return src,test

class MNISTClient(Client):
    def train(self):
        if "fixture" in self.cfg:return super().train()
        import torch
        from torch.utils.data import Subset
        from vrac.legacy_execution import round_client_seed
        start=time.perf_counter();torch.set_num_threads(1)
        if self.dataset is None:self.dataset=fl.dataset("mnist",self.cfg["data"],False)[0]
        model=fl.make_model("mnist",self.cfg["mnist_model"]);fl.restore(model,self.model)
        local=fl.local_train(model,Subset(self.dataset,self.cfg["part"]),epochs=1,batch_size=32,lr=.15,seed=round_client_seed(2026,self.r,self.i,"reference_v5"),device=self.cfg["device"])
        raw=[a-b for a,b in zip(fl.vector(local),self.model)]
        require(len(raw)==self.d and np.isfinite(raw).all(),"nonfinite or wrong update dimension")
        return raw,time.perf_counter()-start

class MNISTRunner(Runner):
    def __init__(self,*args,mnist_model,**kwargs):
        super().__init__(*args,**kwargs);self.mnist_model=mnist_model
    def spawn(self,factory,cfg,group):
        return super().spawn(MNISTClient,dict(cfg,mnist_model=self.mnist_model),group) if factory is Client else super().spawn(factory,cfg,group)

def execute(a):
    started=time.perf_counter()
    out=Path(a.out);v,test=preflight(out,a.model,a.device)
    initial=v["initial"];parts=v["parts"]
    dim=len(initial);nrounds=2 if a.phase=="pilot" else 50
    dump(out/"config.json",dict(scheme="FedAvg",dataset="mnist",model=a.model,dimension=dim,clients=5,rounds=nrounds,phase=a.phase,kind="iid",samples=60000,test_samples=10000,seed=2026,epochs=1,batch=32,lr=.15,seed_rule="reference_v5",aggregation="unquantized float64 sample-weighted mean",initial_reference=v["archive"],initial_reference_sha256=v["archive_sha256"],scope="matched training and ordered partition; frozen fair_http native FedAvg; no VRAC executed; protocol HTTP body only, evaluation separately timed"))
    for n in ("partition.json","model_0.json","receipt.json","rounds.csv","config.json","environment.json","setup.json","audit.json","SHA256SUMS"):
        if n in ("partition.json","model_0.json"):shutil.copyfile(REF/a.model/n,out/n)
        else:
            rd=out/"vrac_reference";rd.mkdir(exist_ok=True)
            shutil.copyfile(REF/a.model/n,rd/n)
    m=fl.make_model("mnist",a.model);fl.restore(m,initial)
    require(model_hash(fl.vector(m))==model_hash(initial),"initial load mismatch")
    rows=[]
    with MNISTRunner("FedAvg",initial,parts,data=str(DATA),device=a.device,mnist_model=a.model) as run:
        dump(out/"setup.json",dict(setup_s=run.setup_s,server_pid=run.server["pid"],client_pids={i:x["pid"] for i,x in run.clients.items()},initial=model_hash(initial),dimension=dim,partition_sha256=digest(out/"partition.json")))
        for r in range(1,nrounds+1):
            t0=time.perf_counter();res=run.run(r)
            require(res["uploads"]==5 and res["verified_clients"]==0 and model_hash(run.model)==res["hash"],"FedAvg participation/model hash")
            require(len(run.model)==dim and np.isfinite(run.model).all() and res["http_bytes"]>0 and res["wall_clock_s"]>0,"invalid model or observed overhead")
            ev=time.perf_counter();fl.restore(m,run.model);metric=fl.evaluate(m,test,device=a.device);m.cpu()
            eval_s=time.perf_counter()-ev
            acc=float(metric["test_accuracy"]);loss=float(metric["test_loss"])
            require(0<=acc<=100 and math.isfinite(loss),"invalid metric")
            dump(out/f"detail_{r}.json",res);dump(out/f"model_{r}.json",run.model)
            ref=v["rows"][r-1]
            line=dict(round=r,scheme="FedAvg",dataset="mnist",model=a.model,dimension=dim,clients=5,kind="iid",phase=a.phase,wall_clock_s=res["wall_clock_s"],online_wall_s=res["online_wall_s"],evaluation_s=eval_s,http_bytes=res["http_bytes"],http_MiB=res["http_MiB"],accuracy_pct=acc,loss=loss,model_sha256=res["hash"],uploads=5,**traffic_roles(res["bytes_by_direction"],"TA"),vrac_accuracy_pct=float(ref["accuracy_pct"]),vrac_loss=float(ref["loss"]),accuracy_gap_pp=acc-float(ref["accuracy_pct"]),round_elapsed_s=time.perf_counter()-t0)
            require(line["cs_tx_bytes"]+line["clients_tx_bytes"]==line["http_bytes"] and line["cs_rx_bytes"]+line["clients_rx_bytes"]==line["http_bytes"],"directional byte accounting")
            rows.append(line);append(out/"rounds.csv",**line);print(line,flush=True)
    require(len(rows)==nrounds and all(model_hash(load(out/f"model_{i}.json"))==r["model_sha256"] for i,r in enumerate(rows,1)),"trajectory mismatch")
    if a.phase=="formal":
        require(nrounds==50,"formal length")
    result=dict(status="PASS",scheme="FedAvg",dataset="mnist",model=a.model,dimension=dim,kind="iid",phase=a.phase,rounds=nrounds,final_accuracy_pct=rows[-1]["accuracy_pct"],vrac_final_accuracy_pct=rows[-1]["vrac_accuracy_pct"],final_gap_pp=rows[-1]["accuracy_gap_pp"],final_loss=rows[-1]["loss"],mean_round_wall_s=float(np.mean([r["wall_clock_s"] for r in rows])),mean_http_MiB=float(np.mean([r["http_MiB"] for r in rows])),total_http_bytes=sum(r["http_bytes"] for r in rows),actual_elapsed_s=time.perf_counter()-started)
    if a.phase=="formal":
        result.update(last15_accuracy_pct=float(np.mean([r["accuracy_pct"] for r in rows[-15:]])),last15_accuracy_sd=float(np.std([r["accuracy_pct"] for r in rows[-15:]],ddof=1)),vrac_last15_accuracy_pct=float(np.mean([r["vrac_accuracy_pct"] for r in rows[-15:]])))
    else:
        result["estimated_50_round_training_and_evaluation_s"]=50*float(np.mean([r["round_elapsed_s"] for r in rows]))
    dump(out/"result.json",result)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--out",required=True);p.add_argument("--model",choices=["medium","large"],required=True);p.add_argument("--phase",choices=["pilot","formal"],required=True);p.add_argument("--device",required=True);execute(p.parse_args())
