"""Fail-closed admission: native fixtures, then native real 3-round oracle pilots.
No local scalar fixture can satisfy this gate.
"""
import argparse,hashlib,json,zipfile,sys,csv,io
from pathlib import Path
from verify_archive import verify,model_hash,check
ROOT=Path(__file__).resolve().parent
FROZEN=json.loads((ROOT/'stage05d_reference_hashes.json').read_text())
def dig(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def manifest():
    return {p.name:dig(p) for p in ROOT.glob('*.py')}
def verify_current(p):
    p=Path(p);check(p.is_file(),'missing archive '+str(p));v=verify(p)
    check(v['status']=='PASS' and v['complete'],'archive not PASS')
    with zipfile.ZipFile(p) as z:
        check(json.loads(z.read('source.json'))==manifest(),'archive source is stale')
        c=json.loads(z.read('config.json'))
        check(c['backend']=='native','not native real crypto')
        return c,v
def gates(home):
    path=home/'outputs/repro_stage05f/gate_archives.txt'
    check(path.is_file(),'run native gates first')
    observed=set()
    for line in path.read_text().splitlines():
        c,v=verify_current(line)
        check(c['fixture'],'gate not fixture')
        observed.add((c['coordinators'],c['fault'],c.get('tamper'),c['rounds'],c['drop_count']))
    expected={(4,f,None,2,1) for f in ('none','co_dropout','co_dropout_early','false_qual','client_dropout','client_revoke','dsc_repair','dsc_bad_answer','dsc_missing_dealer')}
    expected|={(4,f,None,1,1) for f in ('below_quorum','dsc_below_threshold')}
    expected|={(4,'none',t,1,1) for t in ('aggregate','identity','mask')}
    expected|={(31,'none',None,1,1),(31,'co_dropout',None,2,10),(31,'co_dropout_early',None,2,10),(31,'dsc_bad_answer',None,1,1)}
    check(observed==expected,'missing/wrong suite gate: '+str(expected-observed))
    print('PASS native fixture suite',len(observed))
def compare_reference(p,kind,rounds):
    c,v=verify_current(p);r=FROZEN[kind]
    check(c['kind']==kind and c['coordinators']==31 and c['rounds']==rounds and c['fault']=='none' and not c['fixture'] and not c.get('diagnostic_coordinates') and not c.get('tamper'),'wrong FL configuration')
    with zipfile.ZipFile(p) as z:
        check(json.loads(z.read('dataset.json'))==r['dataset'],'dataset reference mismatch')
        part=json.loads(z.read('partition.json'))
        check(hashlib.sha256(json.dumps(part,sort_keys=True,separators=(',',':')).encode()).hexdigest()==r['partition_canonical_sha256'],'partition reference mismatch')
        check(model_hash(json.loads(z.read('model_0.json')))==r['initial_model_sha256'],'initial model reference mismatch')
        rows=list(csv.DictReader(io.StringIO(z.read('rounds.csv').decode())))
        same=sum(row['model_sha256']==r['round_hashes'][int(row['round'])-1] for row in rows)
        check(same==rounds,'model trajectory differs from Stage05D: '+str(same)+'/'+str(rounds))
    print('PASS frozen dataset/partition/model trajectory',kind,same,'/',rounds)
    return c,v
def pilots(home):
    gates(home)
    for kind in ('iid','noniid'):
        pointer=home/f'outputs/repro_stage05f/pilot_{kind}.txt'
        check(pointer.is_file(),'missing pilot '+kind)
        p=pointer.read_text().strip();c,v=compare_reference(p,kind,3)
        check(c['oracle'],'pilot needs independent plaintext oracle')
    print('PASS ADMISSION: native gates + both full-model oracle pilots')
def main():
    a=argparse.ArgumentParser();a.add_argument('mode',choices=['gates','pilots','check_full']);a.add_argument('--home',default='/root/VRAC');a.add_argument('--archive');a.add_argument('--kind',choices=['iid','noniid']);x=a.parse_args()
    if x.mode=='gates':gates(Path(x.home))
    elif x.mode=='pilots':pilots(Path(x.home))
    else:compare_reference(x.archive,x.kind,50)
if __name__=='__main__':main()
