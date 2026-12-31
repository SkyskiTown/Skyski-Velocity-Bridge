#!/usr/bin/env python3
"""Same isolated, loopback-only integration suite for both original adapters.
Requires explicit EULA acceptance, official input jars, Java 25. No credentials or public endpoints.
"""
import argparse, hashlib, hmac, json, os, re, secrets, shutil, socket, struct, subprocess, sys, time, uuid, zipfile
from pathlib import Path
ROOT=next(p for p in Path(__file__).resolve().parents if (p/'versions/B/tools').is_dir())
sys.path.insert(0,str(ROOT/'versions/B/tools'))
from smoke_local import vi, string, frame, read_exact, read_vi, take_vi
from run_integration import unused_port, readlog, wait_log, prepare_proxy, stop
from probe_velocity import Wire, test as real_proxy_test

def sha(p):
    with p.open('rb') as f: return hashlib.file_digest(f,'sha256').hexdigest()
def start(java, jar, cwd, logfile, ram, more=()):
    with logfile.open('wb') as f:
        return subprocess.Popen([str(java),'-XX:ActiveProcessorCount=2','-Xms256M',f'-Xmx{ram}','-jar',str(jar),*more],cwd=cwd,stdin=subprocess.PIPE,stdout=f,stderr=subprocess.STDOUT)
def login(port, name, uid, source='127.0.0.1', host='localhost'):
    s=socket.socket(); s.settimeout(13); s.bind((source,0)); s.connect(('127.0.0.1',port))
    s.sendall(frame(vi(0)+vi(778)+string(host)+struct.pack('>H',port)+vi(2))+frame(vi(0)+string(name)+uid.bytes)); return s
def query(w):
    p,d=w.read(); assert p==4,f'expected query, got {p}'; tx,off=take_vi(d); n,off=take_vi(d,off); assert d[off:off+n]==b'velocity:player_info'; assert len(d)==off+n+1; return tx,d[-1]
def signed(secret,name,uid,version=1,ip='192.0.2.55',properties=True):
    data=vi(version)+string(ip)+uid.bytes+string(name)+vi(int(properties))
    if properties:data+=string('textures')+string('test-skin-property')+b'\x01'+string('test-skin-signature')
    return hmac.digest(secret,data,'sha256')+data
def response(w,tx,blob=b'',success=True): w.send(2,vi(tx)+bytes([int(success)])+blob)
def denied(w):
    try:
        p,_=w.read(); assert p==0,f'unexpected accepted packet {p}'
    except (EOFError,ConnectionResetError,BrokenPipeError): pass

def expect_success(w,name,uid):
    for _ in range(10):
        p,d=w.read()
        if p==0: raise AssertionError('server disconnected valid signed profile')
        if p==3: raise AssertionError('unexpected compression in uncompressed direct probe')
        if p==6:
            assert d==b'\x00',f'unexpected login options {d.hex()}'; w.send(5); continue
        if p==2:
            assert d[:16]==uid.bytes,'UUID changed'; n,off=take_vi(d,16); assert d[off:off+n].decode()==name,'name changed'; off+=n; count,off=take_vi(d,off); props=[]
            for _ in range(count):
                fields=[]
                for i in range(2): n,off=take_vi(d,off); fields.append(d[off:off+n].decode()); off+=n
                sig=d[off]; off+=1
                if sig: n,off=take_vi(d,off); fields.append(d[off:off+n].decode()); off+=n
                props.append(tuple(fields))
            assert ('textures','test-skin-property','test-skin-signature') in props,'profile property changed'
            w.send(3); return
        raise AssertionError(f'unexpected login packet {p}')
    raise AssertionError('no login success')

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--version',choices=['A','B'],required=True); ap.add_argument('--java',type=Path,required=True); ap.add_argument('--server',type=Path,required=True); ap.add_argument('--plugin',type=Path,required=True); ap.add_argument('--velocity',type=Path,required=True); ap.add_argument('--hzl',type=Path); ap.add_argument('--compat',type=Path,required=True); ap.add_argument('--hzl-config',type=Path); ap.add_argument('--hzl-deps',type=Path); ap.add_argument('--scratch',type=Path,required=True); ap.add_argument('--accept-eula',action='store_true',required=True); ap.add_argument('--compression',type=int,choices=[-1,256],default=-1); a=ap.parse_args()
    inputs=[p.resolve(strict=True) for p in (a.server,a.plugin,a.velocity)]; server,plugin,velocity=inputs; java=a.java.resolve(strict=True); hzl=a.hzl.resolve(strict=True) if a.hzl else None
    if hzl:inputs.extend([hzl,a.compat.resolve(strict=True)])
    hashes={p:sha(p) for p in inputs}; root=a.scratch.resolve(); root.mkdir(parents=True,exist_ok=False); backend=root/'backend'; proxy=root/'proxy'; backend.mkdir(); proxy.mkdir(); name='SkyskiModernForwarding' if a.version=='A' else 'SkyskiVelocityModernBridge'; folder=backend/'plugins'/name; folder.mkdir(parents=True); shutil.copy2(plugin,backend/'plugins'/'bridge.jar'); secret=secrets.token_urlsafe(48); (folder/'forwarding.secret').write_text(secret+'\n'); (proxy/'forwarding.secret').write_text(secret+'\n'); (folder/'forwarding.secret').chmod(0o600); (proxy/'forwarding.secret').chmod(0o600)
    (folder/'config.yml').write_text("secret-file: forwarding.secret\ntrusted-proxy-addresses:\n  - '127.0.0.1'\nlogin-timeout-seconds: 4\n" if a.version=='A' else 'experimental-test-only: true\n')
    (backend/'eula.txt').write_text('eula=true\n'); (backend/'spigot.yml').write_text('settings:\n  bungeecord: '+('false' if a.version=='A' else 'true')+'\n'); bp,pp=unused_port(),unused_port()
    while pp==bp:pp=unused_port()
    (backend/'server.properties').write_text('\n'.join(['server-ip=127.0.0.1',f'server-port={bp}','online-mode=false','enforce-secure-profile=false','enable-query=false','enable-rcon=false','prevent-proxy-connections=false','level-type=minecraft:flat','generate-structures=false','level-name=test_world','view-distance=3','simulation-distance=3','spawn-protection=0','enable-command-block=false','enable-status=true',f'network-compression-threshold={a.compression}','max-players=5','motd=isolated test','white-list=false','enforce-whitelist=false'])+'\n'); prepare_proxy(velocity,proxy,bp,pp,a.compression)
    if hzl:
        assert a.hzl_config and a.hzl_deps
        shutil.copy2(hzl,proxy/'plugins'/'HyperZoneLogin.jar')
        shutil.copy2(a.compat,proxy/'plugins'/'SkyskiHZLCompat.jar')
        hc=proxy/'plugins'/'hyperzonelogin'
        shutil.copytree(a.hzl_config,hc,ignore=shutil.ignore_patterns('libs','data','logs','*.db','*.db-*'))
        shutil.copytree(a.hzl_deps,hc/'libs')
        limbo=unused_port()
        c=hc/'core.conf'; c.write_text(c.read_text().replace('auth-port=30066',f'auth-port={limbo}'))
        c=hc/'backend-nanolimbo'/'settings.yml'; c.write_text(c.read_text().replace('port: 30066',f'port: {limbo}'))
    results=[]
    def case(label, fn):
        try:fn(); status='PASS'; detail=''
        except Exception as e:status='FAIL'; detail=f'{type(e).__name__}: {e}'
        results.append(dict(case=label,result=status,detail=detail)); print(f'{a.version} {status} {label} {detail}',flush=True); return status=='PASS'
    def direct(label,action,source='127.0.0.1',host='localhost'):
        def run():
            player='T'+uuid.uuid4().hex[:11]; uid=uuid.uuid4()
            with login(bp,player,uid,source,host) as s: action(Wire(s),player,uid)
        case(label,run)
    def valid(w,n,u):
        tx,v=query(w); response(w,tx,signed(secret.encode(),n,u,v)); expect_success(w,n,u)
    def bad(w,n,u,which):
        tx,v=query(w); key=secret.encode(); body=signed(key,n,u,v)
        if which=='wrong HMAC': body=signed(b'not the disposable test key',n,u,v)
        if which=='tampered':body=bytes([body[0]^1])+body[1:]
        if which=='wrong transaction':tx^=1
        if which=='declined':response(w,tx,success=False);return denied(w)
        if which=='bad IP':body=signed(key,n,u,v,ip='example.invalid')
        if which=='name mismatch':body=signed(key,'OtherName',u,v)
        if which=='unsupported version':body=signed(key,n,u,127)
        if which=='nil signed UUID':body=signed(key,n,uuid.UUID(int=0),v)
        if which=='timeout':return denied(w)
        response(w,tx,body);denied(w)
    def backend_start():
        wait_log(sp,bl,'Done (',timeout=180); marker='Modern forwarding v1 armed' if a.version=='A' else 'EXPERIMENTAL login bridge active'; assert marker in readlog(bl),'startup gate not confirmed'
    def status_ping():
        with socket.create_connection(('127.0.0.1',bp),timeout=3) as s:
            w=Wire(s);w.send(0,vi(778)+string('localhost')+struct.pack('>H',bp)+vi(1));w.send(0);p,d=w.read();assert p==0; n,off=take_vi(d); j=json.loads(d[off:off+n]);assert 'version' in j
    def proxy_start():wait_log(vp,vl,'Done (',timeout=90)
    def play():
        n='P'+uuid.uuid4().hex[:12]; real_proxy_test(pp,n,30); deadline=time.monotonic()+8
        while time.monotonic()<deadline:
            if f'{n} joined the game' in readlog(bl):return
            time.sleep(.2)
        assert False,'backend did not log confirmed join'
    sp=vp=None;bl=backend/'console.txt';vl=proxy/'console.txt'
    try:
        sp=start(java,server,backend,bl,'2G',('nogui',))
        if case('real unmodified Spigot startup and plugin armed',backend_start):
            time.sleep(2); case('native status ping',status_ping)
            if a.compression==-1 and not hzl:
                direct('signed profile UUID/name/properties',valid)
                for n in ['wrong HMAC','tampered','wrong transaction','declined','bad IP','name mismatch','unsupported version','nil signed UUID','timeout']:
                    direct('reject '+n,lambda w,p,u,n=n:bad(w,p,u,n))
                # The input is an extra, untrusted physical IP. Neither path may reach LOGIN success.
                def untrusted(w,n,u):
                    # If a query is received, a same-host source is not restricted at the IP layer.
                    try:p,_=w.read(); assert p==0,f'untrusted source received packet {p}'
                    except (EOFError, ConnectionResetError, BrokenPipeError):pass
                direct('reject unconfigured physical source',untrusted,source='127.0.0.2')
            vp=start(java,velocity,proxy,vl,'1G')
            if case('real Velocity startup'+(' with HZL' if hzl else ''),proxy_start):
                if hzl:
                    def hzl_enabled():
                        l=readlog(vl);assert 'OfflineSubModule' in l and 'HyperZoneLimboServer started' in l; assert not re.search(r'(Unable to load plugin|Could not load plugin|Unable to initialize plugin).*hyperzonelogin',l,re.I)
                    case('HyperZoneLogin plugin loaded',hzl_enabled)
                    from client import connect as encrypted_connect, play as hzl_test
                    case('compatibility plugin armed',lambda: wait_log(vp,vl,'compatibility armed for audited inputs',timeout=8))
                    probe='K'+uuid.uuid4().hex[:12]
                    captured=[]
                    def bad_signature():
                        _,data=encrypted_connect(pp,probe,'bad-signature',source='127.0.0.2');captured.append(data)
                    case('reject bad X25519 transcript signature',bad_signature);time.sleep(4)
                    case('reject replayed transcript',lambda:encrypted_connect(pp,probe,'replay',captured[0],source='127.0.0.3'));time.sleep(4)
                    case('reject early encryption options',lambda:encrypted_connect(pp,probe,'early-options',source='127.0.0.4'));time.sleep(4)
                    n='H'+uuid.uuid4().hex[:12]; pw=secrets.token_urlsafe(15)
                    if not case('HZL unauthenticated wait blocks backend',lambda:hzl_test(pp,n,None,bl,False,5,source='127.0.0.10')):
                        print('Waiting area unverified; remaining credential steps may be blocked',flush=True)
                    time.sleep(4)
                    case('HZL register and actual backend join',lambda:hzl_test(pp,n,'register '+pw+' '+pw,bl,True,source='127.0.0.11'))
                    time.sleep(4)
                    case('HZL wrong password blocks backend',lambda:hzl_test(pp,n,'login '+pw+'wrong',bl,False,5,source='127.0.0.12'))
                    time.sleep(4)
                    case('HZL correct password and actual backend join',lambda:hzl_test(pp,n,'login '+pw,bl,True,source='127.0.0.13'))
                else:
                    case('real proxy -> backend PLAY JoinGame #1',play); time.sleep(4); case('real proxy -> backend PLAY JoinGame #2',play)
    finally:
        stop(vp,b'shutdown\n');stop(sp);(folder/'forwarding.secret').unlink(missing_ok=True);(proxy/'forwarding.secret').unlink(missing_ok=True)
        unchanged=all(sha(p)==h for p,h in hashes.items());results.append(dict(case='all input SHA-256 unchanged',result='PASS' if unchanged else 'FAIL',detail=''));print(a.version,'PASS' if unchanged else 'FAIL','all input SHA-256 unchanged',flush=True)
        (root/'results.json').write_text(json.dumps(results,indent=2,ensure_ascii=False)+'\n')
if __name__=='__main__':main()
