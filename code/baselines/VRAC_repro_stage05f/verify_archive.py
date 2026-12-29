"""Offline evidence integrity check, not a cryptographic public audit."""
import argparse,csv,hashlib,io,json,math,statistics,struct,zipfile
from pathlib import Path

def check(x,msg):
    if not x:raise ValueError(msg)
def model_hash(v):
    check(all(math.isfinite(x) for x in v),'nonfinite model')
    return hashlib.sha256(b'VRAC-MODEL-f64\0'+struct.pack('>Q',len(v))+b''.join(struct.pack('>d',x) for x in v)).hexdigest()
def verify(path):
    with zipfile.ZipFile(path) as z:
        check(z.testzip() is None,'zip CRC')
        names=set(z.namelist());get=lambda n:json.loads(z.read(n))
        cfg=get('config.json');status=get('status.json')
        src=get('source.json')
        for name,h in src.items():
            check(hashlib.sha256(z.read('source/'+name)).hexdigest()==h,'source digest '+name)
        # Require same executable crypto / protocol / wire as this package.
        for name in ('cui_net.py','wire.py','shen_crypto.py','ref_crypto.py','hf48.py','verify_archive.py'):
            check(src[name]==hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest(),'local source mismatch '+name)
        setup=get('setup.json');hf=setup['hf'];check(hf['profile']==cfg['HF'] and hf['public_key_bytes']==48*hf['dimension'],'HF setup evidence')
        rows=list(csv.DictReader(io.StringIO(z.read('rounds.csv').decode()))) if 'rounds.csv' in names else []
        result=dict(archive=Path(path).name,status=status['status'],scope=cfg['scope'],kind=cfg['kind'],fault=cfg['fault'],rows=len(rows),expected_rounds=cfg['rounds'],complete=False)
        check(status['completed_rounds']==len(rows),'round count mismatch')
        expected_reject=bool(cfg['tamper'] or cfg['fault'] in ('below_quorum','dsc_below_threshold'))
        if status['status']=='PASS' and expected_reject:
            e=get('tamper.json');check(e['status']=='PASS' and not rows,'expected rejection evidence')
            expected={'aggregate':'Eq4 failed','identity':'Eq3 failed','mask':'masked digest','below_quorum':'coordinator quorum','dsc_below_threshold':'insufficient valid DSC shares'}[cfg['tamper'] or cfg['fault']]
            check(e['reason']==expected,'unexpected rejection')
            if cfg['tamper']:check(e['model_unchanged'],'tamper changed model')
            result.update(complete=True,expected_rejection=True)
        prior=set()
        for r,row in enumerate(rows,1):
            d=get(f'detail_{r}.json');v=get(f'model_{r}.json');h=model_hash(v)
            check(r==int(row['round'])==d['round'],'round sequence')
            check(not prior.intersection(d['n0']) and all(len(i)==65 and i.startswith('P') for i in d['n0']),'rotating pseudonym evidence');prior=set(d['n2'])
            check(h==row['model_sha256']==d['hash'] and all(x['hash']==h for x in d['client_verify'].values()),'hash mismatch')
            check(sum(d['bytes_by_direction'].values())==d['http_bytes']==int(row['http_bytes']),'byte mismatch')
            check(all(x['hf_digest']==hf['digest'] for x in d['client_verify'].values()),'HF digest consensus')
            check(set(d['client_verify'])==set(d['n2']) and d['verified_clients']==len(d['n2']),'client evidence')
            check(d['online_coordinators']>=d['quorum'] and d['recovered_keys']==d['rotated_keys']==len(d['qual']),'recovery evidence')
            check(sum(d['bytes_by_route'].values())==d['http_bytes'],'route byte mismatch')
            check(d['qual_unconditional_votes']==0 and set(d['qual_complaint_confirmations'])==set(d['qual_proposed'])-set(d['qual']),'QUAL evidence')
            check(all(x>=d['quorum'] for x in d['qual_complaint_confirmations'].values()),'QUAL complaint quorum')
            check(d['ver_provider_count']==d['online_coordinators'] and d['ver_combination_terms']==d['ver_provider_count']*len(d['n2']),'all-provider Ver evidence')
            check(d['n2_quorum_min']>=d['quorum'] and d['dsc_quorum_min']>=d['quorum'] and len(d['dsc_qualified'])==d['dsc_dealers']>=d['quorum'],'quorum evidence')
            check(d['identity_aliases_renewed']==len(d['n2']) and d['identity_updates']==len(d['n2']),'identity renewal evidence')
            check(d['revocation_decryptions']==2*len(d['n3']) and d['revocation_notices']==d['revoked_replay_rejected']==len(d['n3']),'revocation evidence')
            if cfg['fixture'] or cfg.get('oracle'):
                check(d['oracle_max_abs_error'] is not None and d['oracle_max_abs_error']<=(0 if cfg['fixture'] else 1e-7),'oracle error')
            if cfg['fault']=='none' or r>1:
                check(d['dsc_dealers']==cfg['coordinators'] and d['ver_provider_count']==cfg['coordinators'] and not d['qual'] and not d['qual_complaint_confirmations'],'all-online evidence')
            if cfg['fault'] in ('dsc_bad_answer','dsc_missing_dealer') and r==1:
                check('E1' not in d['dsc_qualified'] and d['dsc_dealers']==cfg['coordinators']-1,'DSC exclusion')
            if cfg['fault']=='dsc_repair' and r==1:
                check(d['dsc_dealers']==cfg['coordinators'] and any(v['complaints'] for v in d['dsc_votes'].values()),'DSC repair')
            if cfg['fault'] in ('co_dropout','co_dropout_early') and r==1:
                check(len(d['qual'])==cfg['drop_count'],'dropout count')
                check(d['dsc_dealers']==cfg['coordinators']-(cfg['drop_count'] if cfg['fault']=='co_dropout_early' else 0),'DSC phase dropout')
            if cfg['fault']=='false_qual' and r==1:
                check(d['qual_proposed']==['E1'] and not d['qual'] and d['qual_complaint_confirmations']=={'E1':cfg['coordinators']-1},'false QUAL correction')
            if cfg['fault'] in ('client_revoke','client_dropout') and r==1:
                check(len(d['n2'])==4 and len(d['n3'])==(1 if cfg['fault']=='client_revoke' else 0),'client omission/revocation')
            if cfg['scope']=='paper_aligned_full_fl_PENDING_ADMISSION':
                check(len(v)==6794 and row['accuracy_pct']!='','full model evidence')
        if status['status']=='PASS' and not expected_reject:
            check(len(rows)==cfg['rounds'],'incomplete PASS');result['complete']=True
        if rows:
            result.update(mean_wall_s=statistics.mean(float(r['wall_clock_s']) for r in rows),mean_http_MiB=statistics.mean(int(r['http_bytes'])/2**20 for r in rows),last_accuracy_pct=float(rows[-1]['accuracy_pct']) if rows[-1]['accuracy_pct'] else None)
        return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('archives',nargs='+');a=p.parse_args()
    for path in a.archives:print(json.dumps(verify(path),ensure_ascii=False))
