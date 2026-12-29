"""Two-round loopback HTTP diagnostic, with the original client or context-bound client.
Never archives packet contents, key shares or private masks.
"""
import argparse,copy,hashlib,json,time,sys
from pathlib import Path
import shen_http as sh

class ProbeServer(sh.Server):
    def post(self,path,x):
        if path!='/round':return super().post(path,x)
        current=x['r'];attack=x.get('tamper')
        real_many=self.http.many
        def intercept(urls,role,route,data,measure=True):
            if route=='/verify':
                p=copy.deepcopy(data[sh.IDS[0]]['packet'])
                if current==1:
                    self.saved=p
                elif attack in ('replay','stale_envelope'):
                    data={i:dict(r=1 if attack=='stale_envelope' else current,packet=self.saved) for i in sh.IDS}
                elif attack=='permute':
                    def swap(b,w):
                        assert len(b)==2*w
                        return b[w:]+b[:w]
                    p={**p,'c':swap(p['c'],sh.c.CW),'h':swap(p['h'],sh.c.PW),'sig':swap(p['sig'],sh.c.PW),
                        'rows':{i:swap(b,sh.c.PW) for i,b in p['rows'].items()}}
                    data={i:dict(r=current,packet=p) for i in sh.IDS}
            return real_many(urls,role,route,data,measure)
        self.http.many=intercept
        try:return super().post(path,x)
        finally:self.http.many=real_many

def expected(r):
    q=[sh.model_ints(sh.fixture(i,r,2)) for i in sh.IDS]
    return [sum(v[k] for v in q)/(len(q)*sh.c.SCALE) for k in range(2)]

def snapshots(run):
    return {i:run.control.call(u,'CLIENT','/snapshot',{},False) for i,u in run.clients.items()}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--profile',choices=['original','bound'],required=True)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--backend',choices=['native','reference'],default='native')
    p.add_argument('--timeout',type=int,default=600)
    a=p.parse_args();a.rounds=2;a.fixture=True;a.device='cpu';a.data=''
    assert Path(sh.__file__).resolve().parent.name==a.profile
    root=Path(__file__).resolve().parent
    for k,v in json.loads((root/'original_provenance.json').read_text()).items():
        pp=root/'original'/Path(k).name
        if pp.exists():assert hashlib.sha256(pp.read_bytes()).hexdigest()==v,k
    sh.c.Group(a.backend).backend_gate()
    sh.Server=ProbeServer
    cases=[];start=time.perf_counter();a.out.parent.mkdir(parents=True,exist_ok=True)
    try:
        for attack in ('honest','replay','stale_envelope','permute'):
            with sh.Runner(a,[0.]*2,{i:[int(i)] for i in sh.IDS},2) as run:
                run.round(1)
                prior=snapshots(run);assert all(v==expected(1) for v in prior.values())
                should_accept=attack=='honest' or a.profile=='original' and attack in ('replay','permute')
                assert expected(1)!=expected(2)!=expected(2)[::-1]
                error=None
                try:run.round(2,None if attack=='honest' else attack)
                except ValueError as e:error=str(e)
                accepted=error is None
                after=snapshots(run)
                assert accepted==should_accept,(attack,accepted,error)
                if accepted:
                    want=expected(1) if attack=='replay' else expected(2)[::-1] if attack=='permute' else expected(2)
                    assert all(v==want for v in after.values()),attack
                else:
                    assert error==('round mismatch' if attack=='stale_envelope' else 'BLS aggregate invalid'),error
                    assert after==prior,attack
                record=dict(case=attack,accepted=accepted,expected_acceptance=should_accept,error=error,
                            before_model_hash=sh.model_hash(prior['1']),after_model_hash=sh.model_hash(after['1']),
                            honest_round2_hash=sh.model_hash(expected(2)),all_five_consistent=len({sh.model_hash(v) for v in after.values()})==1,
                            retained_prior_model=after==prior)
                cases.append(record);print(record,flush=True)
        status='PASS_NETWORK_GATE_EXPECTATIONS'
    except BaseException:
        status='FAIL';raise
    finally:
        a.out.write_text(json.dumps(dict(status=status,profile=a.profile,scope='2048-bit real crypto, two coordinates, two rounds, independent loopback actors; not full FL',cases=cases,elapsed_s=time.perf_counter()-start),indent=2)+'\n')
if __name__=='__main__':main()
