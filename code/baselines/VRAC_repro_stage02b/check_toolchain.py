"""Confirm the runtime uses the exact public artifacts recorded in Stage02.
No keygen, secret key paths, datasets or experiment outputs are copied.
"""
import argparse,datetime,hashlib,json,subprocess,zipfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--base',type=Path,required=True)
 p.add_argument('--toolbox',type=Path,required=True);p.add_argument('--home',type=Path,required=True)
 a=p.parse_args();ref=json.loads((HERE/'frozen_stage02.json').read_text())['source_sha256']
 files={}
 for name,h in ref.items():
  path=(HERE/'original'/name if name=='pri_toolbox_http.py' else a.toolbox/name if name in ('ToolboxBridge.java','paillier-2048.jar') else a.base/name)
  got=sha(path);print(('OK' if got==h else 'MISMATCH'),name,got,flush=True)
  if got!=h:raise SystemExit('Historical SHA mismatch; do not run gates')
  files[name]={'sha256':got,'size_bytes':path.stat().st_size}
 for name in ('java','javac'):
  result=subprocess.run([name,'-version'],capture_output=True,text=True,check=True)
  files[name]={'version':(result.stdout+result.stderr).strip()}
 stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%S%fZ')
 dest=a.home/'exports/experiment_packages'/('pri02b_toolchain_'+stamp+'.zip')
 dest.parent.mkdir(parents=True,exist_ok=True)
 report={'status':'PASS_HISTORICAL_SHA_MATCH','files':files,'scope':'source identity, not cryptographic functionality'}
 with zipfile.ZipFile(dest,'x',zipfile.ZIP_DEFLATED) as z:
  for name in ('ToolboxBridge.java','paillier-2048.jar'):
   # Read only the exact two hash-pinned public implementation artifacts.
   blob=(a.toolbox/name).read_bytes()
   if hashlib.sha256(blob).hexdigest()!=ref[name]:raise ValueError('artifact changed during collection')
   z.writestr(name,blob)
  z.writestr('toolchain.json',json.dumps(report,indent=2)+'\n')
 print('PASS TOOLCHAIN',dest,flush=True)
if __name__=='__main__':main()
