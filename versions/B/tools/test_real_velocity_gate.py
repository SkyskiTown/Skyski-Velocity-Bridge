#!/usr/bin/env python3
"""Real official Velocity process -> compiled plugin Netty GateHandler -> test double.
No Mojang server is launched; does not require an EULA acceptance.
All addresses and generated credentials are disposable and loopback only.
"""
import argparse
from pathlib import Path
import secrets
import subprocess
import sys
import time
import uuid
from run_integration import unused_port, prepare_proxy, wait_log, readlog, write_private, start
from probe_velocity import Wire, offline_uuid
from smoke_local import open_login

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--java",default="java")
    ap.add_argument("--classpath",required=True,help="compiled fixture, main plugin JAR and exact Spigot dependencies")
    ap.add_argument("--velocity",type=Path,required=True)
    ap.add_argument("--scratch",type=Path,required=True)
    ap.add_argument("--wrong-secret",action="store_true")
    a=ap.parse_args()
    scratch=a.scratch.resolve();scratch.mkdir(parents=True,exist_ok=False)
    velocity=a.velocity.resolve(strict=True)
    name="Bridge"+uuid.uuid4().hex[:8]
    proxy,fixture=unused_port(),unused_port()
    while proxy==fixture:proxy=unused_port()
    key=scratch/"forwarding.secret";write_private(key,secrets.token_urlsafe(48)+"\n")
    fixture_key=key
    if a.wrong_secret:
        fixture_key=scratch/"fixture.secret";write_private(fixture_key,secrets.token_urlsafe(48)+"\n")
    prepare_proxy(velocity,scratch,fixture,proxy,-1)
    fl=scratch/"fixture.txt";pl=scratch/"velocity-console.txt"
    f=p=None
    try:
        with fl.open("xb") as log:
            f=subprocess.Popen([a.java,"-cp",a.classpath,"town.skyski.forwarding.NettyProxyFixture",
                str(fixture),str(fixture_key),name, *(["reject"] if a.wrong_secret else [])],cwd=scratch,stdout=log,stderr=subprocess.STDOUT)
        wait_log(f,fl,"READY test-double",10)
        p=start(a.java,velocity,scratch,pl,"1G")
        wait_log(p,pl,"Done (",40)
        print("PASS official real Velocity 4.4.2 started in isolated loopback mode",flush=True)
        expected=offline_uuid(name)
        with open_login(proxy,name,expected,"localhost") as sock:
            w=Wire(sock)
            for _ in range(10):
                pid,data=w.read()
                if pid==0:raise AssertionError("proxy LOGIN rejected")
                if pid==2:
                    if data[:16]!=expected.bytes:raise AssertionError("proxy UUID mismatch")
                    w.send(3);break
                if pid==6 and data==b"\x00":w.send(5)
                else:raise AssertionError("unexpected LOGIN packet "+str(pid))
            else:raise AssertionError("no proxy login success")
            status=f.wait(35)
            if status!=0:raise RuntimeError("fixture failed: "+readlog(fl))
            marker="PASS real Velocity wrong shared secret" if a.wrong_secret else "PASS real Velocity signed player identity"
            if marker not in readlog(fl):
                raise AssertionError("no real signed identity evidence")
        print(readlog(fl).strip(),flush=True)
        print("PASS real proxy to plugin forwarding TCP test; simulated native decoder only",flush=True)
    finally:
        if p is not None and p.poll() is None:
            p.terminate()
            try:p.wait(8)
            except subprocess.TimeoutExpired:p.kill();p.wait()
        if f is not None and f.poll() is None:
            f.terminate()
            try:f.wait(5)
            except subprocess.TimeoutExpired:f.kill();f.wait()
        # Dispose generated forwarding secret. Test logs remain in scratch for diagnosis only.
        key.unlink(missing_ok=True)
        fixture_key.unlink(missing_ok=True)

if __name__=="__main__":main()
