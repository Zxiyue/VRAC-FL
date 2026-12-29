"""Offline receipt checks. Never reruns crypto, never treats fixture as FL."""
import argparse,hashlib,json,math,zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
EXPECT={
 'A_all':('A',[1,2,3,4,5],[1,2,3,4,5],None),
 'A_missing_upload':('A',[1,3,5],[1,3,5],None),
 'B_all':('B',[1,2,3,4,5],[1,2,3,4,5],None),
 'B_missing_upload':('B',[1,3,5],[1,3,5],None),
 'B_missing_share':('B',[1,2,3,4,5],[2,4,5],None),
 'B_below_threshold':('B',[1,2,3,4,5],[2,5],'below threshold'),
 'A_tamper_n':('A',[1,3,5],[1,3,5],'invalid active set'),
 'B_tamper_z':('B',[1,3,5],[1,3,5],'invalid active set'),
 'B_tamper_mb':('B',[1,3,5],[1,3,5],'homomorphic hash mismatch'),
}
def require(ok,reason):
 if not ok:raise ValueError(reason)
def digest(b):return hashlib.sha256(b).hexdigest()
def check(path):
 with zipfile.ZipFile(path) as z:
  require(z.testzip() is None,'CRC')
  def js(n):return json.loads(z.read(n))
  cfg=js('config.json');case=cfg['case'];mode,u,d,rejection=EXPECT[case]
  require((cfg['mode'],cfg['uploaders'],cfg['decryptors'],cfg['expected_rejection'])==(mode,u,d,rejection),'configuration')
  require(cfg['modulus_bits']==2048 and cfg['threshold']==3 and cfg['dimension']==101,'crypto fixture configuration')
  require(cfg['weights']=={'1':7000,'2':9000,'3':11000,'4':15000,'5':18000},'fixture weights')
  require(js('status.json')['status']=='PASS','runtime status')
  ref=json.loads((HERE/'frozen_stage02.json').read_text())['source_sha256']
  src={Path(k).name:v for k,v in js('source.json').items()}
  for key,h in ref.items():require(src[key]==h,'historical source '+key)
  for name in ('pri_active_http.py','active_policy.py','original/pri_toolbox_http.py'):
   require(digest(z.read('source/'+name))==digest((HERE/name).read_bytes())==src[Path(name).name],'source '+name)
  setup=js('setup.json')
  require(setup['jar_sha256']==ref['paillier-2048.jar'],'jar')
  require(setup['packing']['modulus_bits']==2048 and setup['packing']['pack_size']==49,'packing')
  require(len(set([setup['server_pid'],*setup['client_pids'].values()]))==6,'independent actors')
  require(len(set([setup['server_java_pid'],*setup['client_java_pids'].values()]))==6,'independent JVMs')
  g=js('gate.json');require(g['status']=='PASS','gate')
  require(g['rejected']==(rejection is not None),'result state')
  if rejection:
   require(g['reason']==rejection and g['unchanged_model'] is True,'negative')
   if case=='B_below_threshold':require(g['bytes_by_direction']['CLIENT->CLIENT']>0,'no peer traffic')
  else:
   a=js('detail.json')
   require(a['uploads']==len(u) and a['verified_clients']==len(d),'roster')
   require(a['active_vector']==[int(i in u) for i in range(1,6)],'Z')
   require(a['denominator']==sum(cfg['weights'][str(i)] for i in u),'denominator')
   require(a['share_messages']==(len(d)*(len(d)-1) if mode=='B' else 0),'share messages')
   require(sum(a['bytes_by_direction'].values())==a['http_bytes'],'traffic')
   require(math.isclose(a['http_bytes']/2**20,a['http_MiB']),'MiB')
   require(g['recipient_hashes_equal'] and 0<=g['oracle_max_abs_error']<1e-12 and a['hash']==g['model_sha256'],'oracle')
   if mode=='B':
    require(set(a['combined_ids'])==set(map(str,d)),'recipients')
    for i,v in a['combined_ids'].items():
     require(len(v)==3 and len(set(v))==3 and int(i) in v and set(v)<=set(d),'selected shares')
  return case,g
def main():
 p=argparse.ArgumentParser();p.add_argument('archives',nargs='+',type=Path);p.add_argument('--require-all',action='store_true');args=p.parse_args()
 results={}
 for path in args.archives:
  case,g=check(path)
  require(case not in results,'duplicate case '+case)
  results[case]=g;print('PASS receipt',case,str(path))
 for a,b in (('A_all','B_all'),('A_all','B_missing_share'),('A_missing_upload','B_missing_upload')):
  if a in results and b in results:require(results[a]['model_sha256']==results[b]['model_sha256'],'cross-case model mismatch')
 if args.require_all:require(set(results)==set(EXPECT),'missing case(s): '+str(sorted(set(EXPECT)-set(results))))
 print('RECEIPTS VERIFIED',len(results),'/',len(EXPECT),'(controlled single-round TD fixtures only)')
if __name__=='__main__':main()
