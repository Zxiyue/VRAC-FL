"""Actual HTTP POST request+response body counting, tagged binary frame."""
import json,struct,urllib.request,threading,time,os,sys,socket,urllib.error,http.client
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
MAX=100_000_000
LISTEN_BACKLOG=256
class ActorHTTPServer(ThreadingHTTPServer):
    # Python 3.13 TCPServer default is only 5. Set before bind/listen.
    request_queue_size=LISTEN_BACKLOG
    def handle_error(self,request,client_address):
        transport_event("handler",getattr(self,"actor_role","unknown"),"unknown","unknown",sys.exc_info()[1])

def transport_event(stage,source,dest,path,e):
    line=json.dumps(dict(event="rpc_transport_failure",stage=stage,source=source,dest=dest,path=path,exception=type(e).__name__,errno=getattr(e,"errno",None),pid=os.getpid()),separators=(",",":"))
    print(line,file=sys.stderr,flush=True)
    target=os.environ.get("FEDAGG_TRANSPORT_EVENTS")
    if target:
        try:
            fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
            try:os.write(fd,(line+"\n").encode())
            finally:os.close(fd)
        except OSError:pass
ROLES=('CLIENT','CS','MO','BOARD','VERIFIER')
EDGES=tuple(a+'->'+b for a in ROLES for b in ROLES)
# Fixed route/body ledger; count each actual completed RPC once, by request/response.
PATHS=('pk','enroll','embed','window','setup','join','upload','boundary','self','verify','audit','complaint','forensic','buyer','deliver','challenge','read','append:params','append:manifest','append:join','append:upload','append:inc','append:stabilize','append:freeze','append:token','append:ownership','append:forensic','other')
ROUTE_KEYS=tuple((a,b,p,d) for a in ROLES for b in ROLES for p in PATHS for d in ('req','res'))
ROUTE_INDEX={k:i+len(EDGES) for i,k in enumerate(ROUTE_KEYS)}
COUNT_SIZE=len(EDGES)+len(ROUTE_KEYS)
def snapshot(c):return list(c)[:len(EDGES)]
def route_snapshot(c):return list(c)[len(EDGES):]
def route_diff(before,after):
    return {'|'.join(k):v-u for k,u,v in zip(ROUTE_KEYS,before,after) if v-u}

def check(x,msg):
    if not x:raise ValueError(msg)
def encode(obj):
    blocks=[]
    def walk(v):
        if isinstance(v,bytes):
            blocks.append(v);return {'__bin__':len(v)}
        if isinstance(v,dict):
            check('__bin__' not in v,'bad marker')
            return {str(k):walk(x) for k,x in sorted(v.items())}
        if isinstance(v,list):return [walk(x) for x in v]
        return v
    meta=json.dumps(walk(obj),sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    result=b'SH04'+struct.pack('>I',len(meta))+meta+b''.join(blocks)
    check(len(result)<=MAX,'oversize message');return result
def decode(raw):
    check(8<=len(raw)<=MAX and raw[:4]==b'SH04','bad frame')
    n=struct.unpack('>I',raw[4:8])[0];off=8+n;check(8<off<=len(raw),'bad metadata')
    obj=json.loads(raw[8:off])
    def walk(v):
        nonlocal off
        if isinstance(v,dict):
            if '__bin__' in v:
                k=v['__bin__'];check(set(v)=={'__bin__'} and type(k)==int and k>=0 and off+k<=len(raw),'invalid binary block')
                a=raw[off:off+k];off+=k;return a
            return {k:walk(x) for k,x in sorted(v.items())}
        if isinstance(v,list):return [walk(x) for x in v]
        return v
    r=walk(obj);check(off==len(raw) and encode(r)==raw,'noncanonical frame');return r
class HTTP:
    def __init__(self,role,count,token,timeout):self.role=role;self.count=count;self.token=token;self.timeout=timeout
    def call(self,url,role,path,obj,measure=True):
        a=encode(obj);req=urllib.request.Request(url+path,data=a,headers={'Content-Type':'application/octet-stream','X-Run-Token':self.token},method='POST')
        try:
            with urllib.request.urlopen(req,timeout=self.timeout) as res:b=res.read(MAX+1)
        except (OSError,urllib.error.URLError,http.client.HTTPException) as e:
            # Never auto-retry a state-changing RPC: delivery may already have occurred.
            transport_event('client',self.role,role,path,getattr(e,'reason',e));raise
        if measure:
            i,j=EDGES.index(self.role+'->'+role),EDGES.index(role+'->'+self.role)
            p=path.lstrip('/')
            if p=='append':p+=':'+str(obj.get('kind'))
            if p not in PATHS:p='other'
            with self.count.get_lock():
                self.count[i]+=len(a);self.count[j]+=len(b)
                self.count[ROUTE_INDEX[(self.role,role,p,'req')]]+=len(a);self.count[ROUTE_INDEX[(self.role,role,p,'res')]]+=len(b)
        z=decode(b);check(z.get('ok') is True,z.get('error','RPC rejected'));return z['value']
    def many(self,urls,role,path,data,measure=True):
        with ThreadPoolExecutor(max_workers=len(urls)) as pool:
            jobs={i:pool.submit(self.call,u,role,path,data[i],measure) for i,u in urls.items()}
            return {i:v.result() for i,v in jobs.items()}
def start(factory,cfg,role,count,token,timeout,pipe):
    import os
    try:
        api=factory(cfg,HTTP(role,count,token,timeout))
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*_):pass
            def do_POST(self):
                try:
                    check(self.headers.get('X-Run-Token')==token,'invalid token')
                    n=int(self.headers['Content-Length']);check(0<n<=MAX,'oversize message')
                    raw=encode({'ok':True,'value':api.post(self.path,decode(self.rfile.read(n)))})
                except Exception as e:
                    # Only emit protocol error, never print private data/key.
                    import traceback,sys,os
                    if os.environ.get('SHEN_TRACE_SAFE')=='1':
                        print('RPC failure',role,self.path,type(e).__name__,[(f.name,f.lineno) for f in traceback.extract_tb(e.__traceback__)],file=sys.stderr,flush=True)
                    safe={'commitment','DSC disqualified: restart required','Eq3 failed','masked digest','Eq4 failed','model outside signed bound','invalid model bound','invalid vector encoding','invalid masks','BLS aggregate invalid','commitment sum invalid','decrypted sum mismatch','roster mismatch','duplicate client','round mismatch','model context mismatch','invalid ciphertext','missing upload','invalid route','client not ready'}
                    raw=encode({'ok':False,'error':str(e) if str(e) in safe else type(e).__name__})
                try:
                    self.send_response(200);self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
                except (OSError,http.client.HTTPException) as e:
                    transport_event('response',role,'caller',self.path,e)
                    raise
        with ActorHTTPServer(('127.0.0.1',0),Handler) as srv:
            srv.actor_role=role
            pipe.send({'url':f'http://127.0.0.1:{srv.server_port}','pid':os.getpid()});pipe.close();srv.serve_forever()
    except BaseException:
        import contextlib
        with contextlib.suppress(Exception):pipe.send({'error':'actor startup failure'})
        raise
