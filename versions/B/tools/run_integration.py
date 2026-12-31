#!/usr/bin/env python3
"""Actual Spigot + Velocity integration test in a fresh loopback-only scratch directory.
Never runs against an existing server; never writes to input artifacts.
Only invoke --accepted-eula after the operator explicitly accepts the Minecraft EULA.
"""
import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
import uuid
import zipfile

ROOT=Path(__file__).resolve().parent.parent

def sha(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def unused_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1",0))
        return s.getsockname()[1]

def readlog(p):
    return p.read_text(encoding="utf-8",errors="replace") if p.exists() else ""

def wait_log(proc, path, needle, timeout=180):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if proc.poll() is not None:
            raise RuntimeError(f"process {path.name} exited with {proc.returncode}")
        if needle in readlog(path):return
        time.sleep(.5)
    raise TimeoutError(f"no {needle!r} in {path.name}")

def write_private(p,text):
    with p.open("x",encoding="utf-8") as f:
        f.write(text)
    p.chmod(0o600)

def start(java, jar, cwd, logfile, xmx, more=()):
    f=logfile.open("xb")
    try:
        return subprocess.Popen([java,"-Xms256M",f"-Xmx{xmx}","-jar",str(jar),*more],
              cwd=cwd,stdin=subprocess.PIPE,stdout=f,stderr=subprocess.STDOUT)
    finally:
        f.close()

def stop(proc, command=b"stop\n"):
    if proc is None or proc.poll() is not None:return
    try:
        proc.stdin.write(command);proc.stdin.flush();proc.wait(30)
    except (BrokenPipeError,subprocess.TimeoutExpired):
        proc.terminate()
        try:proc.wait(10)
        except subprocess.TimeoutExpired:proc.kill();proc.wait()

def prepare_proxy(velocity, path, back_port, proxy_port, compression):
    with zipfile.ZipFile(velocity) as z:
        config=z.read("default-velocity.toml").decode()
    replaces={
       'bind':f'"127.0.0.1:{proxy_port}"',
       'online-mode':'false',
       'force-key-authentication':'false',
       'player-info-forwarding-mode':'"modern"',
       'enable-player-address-logging':'false',
       'compression-threshold':str(compression),
       'lobby':f'"127.0.0.1:{back_port}"'
    }
    for k,v in replaces.items():
        config,n=re.subn(r"(?m)^"+re.escape(k)+r"\s*=.*$",k+" = "+v,config)
        if n!=1:raise AssertionError(f"unexpected official Velocity config field {k}")
    (path/"velocity.toml").write_text(config,encoding="utf-8")
    metrics=path/"plugins"/"bStats"
    metrics.mkdir(parents=True,exist_ok=False)
    (metrics/"config.txt").write_text("enabled=false\nserver-uuid="+str(uuid.uuid4())+"\nlog-errors=false\nlog-sent-data=false\nlog-response-status-text=false\n",encoding="utf-8")

def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--java",default="java")
    for name in ("server","plugin","velocity","scratch"):
        a.add_argument("--"+name,type=Path,required=True)
    a.add_argument("--accepted-eula",action="store_true",required=True)
    a.add_argument("--compression",type=int,choices=[-1,256],default=-1)
    args=a.parse_args()
    server,plugin,velocity=[p.resolve(strict=True) for p in (args.server,args.plugin,args.velocity)]
    checks={p:sha(p) for p in (server,plugin,velocity)}
    scratch=args.scratch.resolve()
    scratch.mkdir(parents=True,exist_ok=False)
    back=scratch/"backend";proxy=scratch/"proxy"
    back.mkdir();proxy.mkdir()
    pluginfolder=back/"plugins"/"SkyskiVelocityModernBridge";pluginfolder.mkdir(parents=True)
    shutil.copy2(plugin,back/"plugins"/plugin.name)
    secret=secrets.token_urlsafe(48)
    write_private(pluginfolder/"forwarding.secret",secret+"\n")
    write_private(proxy/"forwarding.secret",secret+"\n")
    (pluginfolder/"config.yml").write_text("experimental-test-only: true\n",encoding="utf-8")
    (back/"spigot.yml").write_text("settings:\n  bungeecord: true\n",encoding="utf-8")
    (back/"eula.txt").write_text("eula=true\n",encoding="utf-8")
    back_port,proxy_port=unused_port(),unused_port()
    while proxy_port==back_port:proxy_port=unused_port()
    (back/"server.properties").write_text("\n".join([
        "server-ip=127.0.0.1",f"server-port={back_port}","online-mode=false",
        "enforce-secure-profile=false","enable-query=false","enable-rcon=false",
        "prevent-proxy-connections=false","level-type=minecraft:flat","generate-structures=false",
        "level-name=test_world","view-distance=3","simulation-distance=3","spawn-protection=0",
        "sync-chunk-writes=true",f"network-compression-threshold={args.compression}",
        "max-players=5","motd=Isolated bridge validation","white-list=false","enforce-whitelist=false"
    ])+"\n",encoding="utf-8")
    prepare_proxy(velocity,proxy,back_port,proxy_port,args.compression)
    print("Input SHA-256:",*(f"{p.name} {h}" for p,h in checks.items()),sep="\n",flush=True)
    bp=vp=None; bl=back/"test-console.txt"; vl=proxy/"test-console.txt"
    try:
        bp=start(args.java,server,back,bl,"2G",("nogui",))
        wait_log(bp,bl,"Done (")
        if "EXPERIMENTAL login bridge active" not in readlog(bl):
            raise AssertionError("bridge startup not confirmed")
        print("PASS unmodified Spigot backend started and plugin hook installed",flush=True)
        if args.compression==-1:
            subprocess.run([sys.executable,str(ROOT/"tools/smoke_local.py"),"--port",str(back_port),
                            "--test-secret",str(pluginfolder/"forwarding.secret"),"--isolated-test"],check=True)
        vp=start(args.java,velocity,proxy,vl,"1G")
        wait_log(vp,vl,"Done (",timeout=60)
        print("PASS actual Velocity started",flush=True)
        for _ in range(2):
            name="Bridge"+uuid.uuid4().hex[:8]
            subprocess.run([sys.executable,str(ROOT/"tools/probe_velocity.py"),"--port",str(proxy_port),
                            "--name",name,"--isolated-test"],check=True)
            if name not in readlog(bl):raise AssertionError("backend log did not observe the test player")
        print("PASS actual proxy and backend two independent 26.4 logins",flush=True)
        if "Bridge initialization failed" in readlog(bl):raise AssertionError("bridge failure observed")
    finally:
        stop(vp,b"shutdown\n");stop(bp)
        (pluginfolder/"forwarding.secret").unlink(missing_ok=True)
        (proxy/"forwarding.secret").unlink(missing_ok=True)
        for p,h in checks.items():
            if sha(p)!=h:raise AssertionError("input artifact changed: "+str(p))
        print("PASS every input SHA-256 unchanged",flush=True)
        print(f"Disposable test files remain only in {scratch}; do not package logs/worlds/secrets.")
    print("This validates only isolated backend forwarding, not HyperZoneLogin auth modules or gameplay bug parity.")

if __name__=="__main__":main()
