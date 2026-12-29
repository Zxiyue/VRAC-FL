#!/usr/bin/env python3
"""Run every selected independent case once; fail closed within a case,
continue to next case after cleanup. No parent train archive is overwritten.
"""
from __future__ import annotations
import argparse,datetime,json,os,signal,subprocess,sys,time,traceback,uuid
from pathlib import Path
from common import *

def cases():
    return [dict(id=f"F{i+1:02d}_{model}_{phase}",model=model,phase=phase,group="fedavg",script="experiment.py",args=["--model",model,"--phase",phase],timeout=900 if phase=="pilot" else 3600)
            for i,(model,phase) in enumerate((m,p) for m in ("medium","large") for p in ("pilot","formal"))]

def terminate_group(p):
    # All spawned role processes, chain services and evaluator processes share this
    # case's new session/process group. Never signal any other process group.
    try:os.killpg(p.pid,signal.SIGTERM)
    except ProcessLookupError:return
    deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        p.poll()
        try:os.killpg(p.pid,0)
        except ProcessLookupError:return
        time.sleep(.25)
    try:os.killpg(p.pid,signal.SIGKILL)
    except ProcessLookupError:pass
    try:p.wait(timeout=10)
    except subprocess.TimeoutExpired:raise RuntimeError("own case process group did not terminate")
    # A killed descendant can remain briefly as a reparented zombie; verify
    # no live processes in the process group before starting another task.
    survivors=[]
    for loc in Path("/proc").glob("[0-9]*/stat"):
        try:
            after=loc.read_text().rsplit(")",1)[1].split()
            if int(after[2])==p.pid and after[0]!="Z":survivors.append(loc.parent.name)
        except (OSError,ValueError,IndexError):pass
    require(not survivors,"own case group still has live processes: "+str(survivors))

def execute(a,selected):
    tag=datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"_"+uuid.uuid4().hex[:8]
    base=ROOT/"outputs/v39_mnist_fedavg"/tag; base.mkdir(parents=True,exist_ok=False)
    dump(base/"plan.json",dict(tag=tag,selected=selected,device=a.device,source=source_receipt(),timeout_factor=a.timeout_factor))
    # Copy precisely the newly authored source artifacts, not role state or original archives.
    sroot=base/"overlay_source";sroot.mkdir()
    for f in HERE.iterdir():
        if f.is_file() and (f.suffix in (".py",".sh",".md",".json",".txt") or f.name=="SHA256SUMS"):
            if f.is_file():shutil.copy2(f,sroot/f.name)
    all_results=[];start=time.perf_counter();safe=True
    print("SUITE",tag,"output",base,flush=True)
    try:
        for case in selected:
            ident=case["id"];out=base/ident;out.mkdir()
            if case["phase"]=="formal" and not any(x["model"]==case["model"] and x["phase"]=="pilot" and x["status"]=="PASS" for x in all_results):
                skip=dict(id=ident,model=case["model"],phase=case["phase"],group=case["group"],status="NOT_RUN",reason="matching pilot did not pass")
                dump(out/"status.json",skip);all_results.append(skip);dump(base/"results.json",all_results)
                print("NOT_RUN",ident,skip["reason"],flush=True);continue
            started=time.perf_counter();status="FAIL";err=None;rc=None;archive=None;p=None
            command=[sys.executable,str(HERE/case["script"]),"--out",str(out),*case["args"]]
            command+=["--device",a.device]
            try:
                dump(out/"source_pin.json",dict(case=ident,**source_receipt()))
                shutil.copy2(BASE/"SHA256SUMS",out/"base_SHA256SUMS.txt")
                shutil.copytree(sroot,out/"overlay_source")
                dump(out/"command.json",command); print("START",ident,flush=True)
                with (out/"run.log").open("w",encoding="utf8") as log:
                    p=subprocess.Popen(command,cwd=HERE,stdout=log,stderr=subprocess.STDOUT,start_new_session=True,env=os.environ.copy())
                    deadline=time.monotonic()+case["timeout"]*a.timeout_factor; last_notice=0
                    while p.poll() is None:
                        remain=deadline-time.monotonic()
                        if remain<=0:raise TimeoutError("case watchdog expired")
                        if time.monotonic()-last_notice>60:
                            print("RUNNING",ident,"elapsed_s",round(time.perf_counter()-started,1),flush=True);last_notice=time.monotonic()
                        time.sleep(min(2,max(.1,remain)))
                    rc=p.returncode
                require(rc==0,"case exited "+str(rc))
                require((out/"result.json").is_file() and load(out/"result.json")["status"]=="PASS","case result missing or rejected")
                require(load(out/"result.json")["rounds"]==(2 if case["phase"]=="pilot" else 50),"round count mismatch")
                status="PASS"
            except KeyboardInterrupt:
                err="operator interrupted";safe=False;raise
            except Exception as e:
                err=f"{type(e).__name__}: {str(e)[:1500]}"; print("CASE ERROR",ident,err,flush=True)
            finally:
                if p is not None:
                    try:terminate_group(p);rc=p.poll()
                    except Exception as e:
                        safe=False;status="FAIL";err=f"cleanup failure: {e}"
                elapsed=time.perf_counter()-started
                dump(out/"status.json",dict(id=ident,status=status,elapsed_s=elapsed,returncode=rc,error=err))
                # Public experiment sources are common and included in suite archive.
                target=ARCHIVES/f"v39mnistfedavg_{tag}_{ident}.zip"
                try:archive=make_archive(out,target)
                except Exception as e: status="FAIL";err=f"case archive creation failed: {e}";dump(out/"status.json",dict(id=ident,status=status,elapsed_s=elapsed,returncode=rc,error=err))
                result=dict(id=ident,model=case["model"],phase=case["phase"],group=case["group"],status=status,elapsed_s=elapsed,returncode=rc,error=err,archive=archive)
                if status=="PASS":result["metrics"]=load(out/"result.json")
                all_results.append(result);dump(base/"results.json",all_results)
                print(status,ident,round(elapsed,1),archive,flush=True)
            if not safe:
                print("UNSAFE CLEANUP: halt launch only; inspect remaining owned processes",flush=True);break
    finally:
        if len(all_results)<len(selected):
            for c in selected[len(all_results):]:all_results.append(dict(id=c["id"],model=c["model"],phase=c["phase"],group=c["group"],status="NOT_RUN",reason="supervisor interrupted or unsafe cleanup"))
        dump(base/"results.json",all_results)
        summary=dict(tag=tag,elapsed_s=time.perf_counter()-start,pass_count=sum(x["status"]=="PASS" for x in all_results),fail_count=sum(x["status"]=="FAIL" for x in all_results),not_run=sum(x["status"]=="NOT_RUN" for x in all_results),cases=all_results)
        dump(base/"summary.json",summary)
        # Manifest of case archives, plus plan, logs, results, code. No large
        # duplicated child archive bytes; case ZIPs remain separate.
        for c in all_results:
            if c.get("archive"):
                p=Path(c["archive"]); c["archive_sha256"]=digest(p) if p.is_file() else None
        dump(base/"results.json",all_results);dump(base/"summary.json",summary)
        summary_dir=base/"suite_receipt";summary_dir.mkdir()
        accepted=[x["metrics"] for x in all_results if x["status"]=="PASS" and x["phase"]=="formal"]
        for row in accepted:append(summary_dir/"formal_summary.csv",**row)
        summary["formal_pass_count"]=len(accepted)
        dump(base/"summary.json",summary)
        for name in ("plan.json","results.json","summary.json"):shutil.copy2(base/name,summary_dir/name)
        shutil.copytree(sroot,summary_dir/"overlay_source")
        for c in all_results:
            q=base/c["id"]/"status.json"
            if q.is_file():shutil.copy2(q,summary_dir/(c["id"]+"_status.json"))
        sarchive=make_archive(summary_dir,ARCHIVES/f"v39mnistfedavg_{tag}_SUITE.zip")
        print("SUITE RECEIPT",sarchive,flush=True)
        print("PASS",summary["pass_count"],"FAIL",summary["fail_count"],"NOT_RUN",summary["not_run"],flush=True)
    return 0 if len(all_results)==len(selected) and all(x["status"]=="PASS" for x in all_results) else 1

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",nargs="?",choices=["all","plan","check"],default="all")
    parser.add_argument("--device",default=os.getenv("VRAC_DEVICE","cuda:0"))
    parser.add_argument("--only",action="append",choices=["medium","large"],default=[],help="model(s); pilot is always required")
    parser.add_argument("--timeout-factor",type=float,default=1.0)
    a=parser.parse_args();require(.25<=a.timeout_factor<=4,"timeout factor outside allowed range")
    plan=cases();
    selected=[c for c in plan if (a.mode in ("all","plan","check") or c["group"]==a.mode) and (not a.only or c["model"] in a.only)]
    require(bool(selected),"no selected cases")
    if a.mode=="plan":
        for c in selected:print(c["id"],c["group"]," ".join(c["args"]))
        return 0
    count=verify_base(); print("frozen source verified",count,"files",flush=True)
    require(all(os.environ.get(k)=="on" for k in FLAGS),"optimized flags must all be on")
    if a.mode=="check":
        from experiment import preflight
        import tempfile
        import gmpy2,torch,torchvision,cryptography,numpy
        print("dependencies",torch.__version__,torchvision.__version__,gmpy2.version(),flush=True)
        for c in selected:
            model=c["model"]
            if c["phase"]!="pilot":continue
            with tempfile.TemporaryDirectory() as tmp:
                preflight(Path(tmp),model,a.device)
                print("verified historical archives, data, partition and initial",model,flush=True)
        return 0
    def interrupt(*_):raise KeyboardInterrupt("operator stopped suite")
    signal.signal(signal.SIGTERM,interrupt)
    return execute(a,selected)
if __name__=="__main__":sys.exit(main())
