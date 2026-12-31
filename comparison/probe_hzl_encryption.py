#!/usr/bin/env python3
"""Isolated pre-authentication comparison: inspect only the advertised public key.
No online-account authentication, no credential transmission, no external server connection.
Requires Python cryptography and the supplied verified official JAR/config inputs.
"""
import argparse, secrets, shutil, sys, uuid
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.hazmat.primitives.asymmetric import rsa, x25519
from compare import ROOT, start, unused_port, prepare_proxy, wait_log, stop, sha, readlog
from smoke_local import open_login, take_vi
from probe_velocity import Wire, offline_uuid
def inspect(port):
    name='H'+uuid.uuid4().hex[:12]
    with open_login(port,name,offline_uuid(name),'localhost') as s:
        s.settimeout(12); p,d=Wire(s).read()
        assert p==1,f'expected clientbound encryption request, packet={p}'
        # 26.4: salt i64, server id string, DER public key byte array, authenticate bool.
        n,o=take_vi(d,8); o+=n
        n,o=take_vi(d,o)
        assert o+n+1==len(d),'unexpected key request layout'
        k=load_der_public_key(d[o:o+n])
        alg='RSA' if isinstance(k,rsa.RSAPublicKey) else 'X25519' if isinstance(k,x25519.X25519PublicKey) else type(k).__name__
        print('Observed 26.4 encryption request key algorithm:',alg,flush=True)
        return alg
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ['java','velocity','hzl','hzl-config','hzl-deps','scratch']:p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args(); root=a.scratch.resolve();root.mkdir(parents=True,exist_ok=False)
    java=a.java.resolve(strict=True); velocity=a.velocity.resolve(strict=True); hz=a.hzl.resolve(strict=True)
    inputs={f:sha(f) for f in [velocity,hz]}
    results={}
    for mode in ['native','hzl']:
        path=root/mode;path.mkdir(); port=unused_port(); backend=unused_port(); prepare_proxy(velocity,path,backend,port,256)
        (path/'forwarding.secret').write_text(secrets.token_urlsafe(48)+'\n')
        if mode=='native':
            f=path/'velocity.toml';f.write_text(f.read_text().replace('online-mode = false','online-mode = true'))
        else:
            shutil.copy2(hz,path/'plugins'/'HyperZoneLogin.jar')
            hc=path/'plugins'/'hyperzonelogin';shutil.copytree(a.hzl_config,hc,ignore=shutil.ignore_patterns('libs','data','logs','*.db','*.db-*'));shutil.copytree(a.hzl_deps,hc/'libs')
            q=unused_port(); f=hc/'core.conf';f.write_text(f.read_text().replace('auth-port=30066',f'auth-port={q}'));f=hc/'backend-nanolimbo'/'settings.yml';f.write_text(f.read_text().replace('port: 30066',f'port: {q}'))
        proc=None
        try:
            proc=start(java,velocity,path,path/'console.txt','1G');wait_log(proc,path/'console.txt','Done (',timeout=60)
            print(mode,flush=True);results[mode]=inspect(port)
        finally:
            stop(proc,b'shutdown\n');(path/'forwarding.secret').unlink(missing_ok=True)
    assert all(sha(f)==h for f,h in inputs.items())
    print('RESULT:',results,flush=True)
if __name__=='__main__':main()
