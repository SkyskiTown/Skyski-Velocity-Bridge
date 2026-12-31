#!/usr/bin/env python3
"""Isolated Spigot 26.4 login-phase acceptance test. No real player accounts/production secrets."""
import argparse
import contextlib
import hashlib
import hmac
import pathlib
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import uuid
import os

PROTOCOL=778
PROFILE=uuid.UUID("667233ea-8dce-413d-ab93-33b17942e8fe")
UNSIGNED=uuid.UUID("9caecf43-a10c-4c31-8afe-5779c06e129b")
IP="192.0.2.55"
PROPERTY=("textures","test-skin-property","test-skin-signature")
def varint(v):
    assert 0<=v<2**31
    out=bytearray()
    while v>127:
        out.append((v&127)|128); v>>=7
    return bytes(out)+bytes([v])
def string(s):
    b=s.encode("utf8")
    return varint(len(b))+b
def exact(conn,n):
    b=bytearray()
    while len(b)<n:
        chunk=conn.recv(n-len(b))
        if not chunk: raise EOFError("connection closed")
        b.extend(chunk)
    return bytes(b)
def readint(read):
    value=0
    for i in range(5):
        b=read(1)[0]; value|=(b&127)<<(7*i)
        if not b&128: return value
    raise ValueError("invalid varint")
class Reader:
    def __init__(self,data): self.data=data; self.pos=0
    def read(self,n):
        if not 0<=n<=len(self.data)-self.pos: raise ValueError("truncated")
        b=self.data[self.pos:self.pos+n]; self.pos+=n; return b
    def vint(self): return readint(self.read)
    def str(self): return self.read(self.vint()).decode("utf8")
    def rest(self): return self.read(len(self.data)-self.pos)
def recv(conn):
    n=readint(lambda n:exact(conn,n))
    if not 0<n<=2**21: raise ValueError("invalid packet size")
    r=Reader(exact(conn,n))
    return r.vint(),r
def send(conn,tag,payload=b""):
    data=varint(tag)+payload
    conn.sendall(varint(len(data))+data)
def connect(port,name,source="127.0.0.1"):
    conn=socket.socket()
    conn.bind((source,0))
    conn.settimeout(12)
    conn.connect(("127.0.0.1",port))
    send(conn,0,varint(PROTOCOL)+string("localhost")+struct.pack(">H",port)+varint(2))
    send(conn,0,string(name)+UNSIGNED.bytes)
    return conn
def query(conn):
    tag,r=recv(conn)
    assert tag==4, f"expected query 4, got {tag}"
    tx=r.vint()
    assert r.str()=="velocity:player_info" and r.rest()==b"\x01"
    return tx
def payload(secret,name,version=1,ip=IP,uid=PROFILE):
    prop_name,prop_value,prop_sig=PROPERTY
    body=varint(version)+string(ip)+uid.bytes+string(name)+varint(1)
    body+=string(prop_name)+string(prop_value)+b"\x01"+string(prop_sig)
    return hmac.digest(secret,body,"sha256")+body
def answer(conn,tx,data):
    send(conn,2,varint(tx)+b"\x01"+data)
def ensure_denied(conn):
    # A denied login may produce a disconnect packet or simply close the TCP connection.
    try:
        tag,r=recv(conn)
        assert tag==0, f"rejected login unexpectedly received packet {tag}"
    except (EOFError,ConnectionResetError,BrokenPipeError):
        pass

def run_cases(port,secret):
    # Exact name/UUID/properties must survive Spigot's normal login lifecycle.
    with connect(port,"SkyskiTest") as c:
        tx=query(c); answer(c,tx,payload(secret,"SkyskiTest"))
        tag,r=recv(c)
        assert tag==2,f"valid forwarding: expected login finished 2, received {tag}"
        assert uuid.UUID(bytes=r.read(16))==PROFILE,"wrong forwarded UUID"
        assert r.str()=="SkyskiTest","wrong forwarded name"
        count=r.vint()
        properties=[]
        for _ in range(count):
            name,value=r.str(),r.str()
            signed=r.read(1)
            signature=r.str() if signed==b"\x01" else None
            properties.append((name,value,signature))
        assert PROPERTY in properties,"forwarded properties lost"
        # Acknowledge after reading the actual login-finished packet and permit the
        # server's normal configuration transition. Full world join is a separate test.
        send(c,3)
        print("PASS native Spigot login success, forwarded UUID/name/properties")
    cases=[
      ("wrong secret",lambda d:payload(b"wrong test secret, not actual secret!","BadSecret")),
      ("tampered signature",lambda d:bytes([d[0]^1])+d[1:]),
      ("unknown forwarding version",lambda d:payload(secret,"BadVersion",version=4)),
      ("invalid forwarded IP",lambda d:payload(secret,"BadIP",ip="example.invalid")),
      ("profile name mismatch",lambda d:payload(secret,"OtherName")),
      ("empty forwarded UUID",lambda d:payload(secret,"BadUUID",uid=uuid.UUID(int=0))),
    ]
    names=["BadSecret","BadMAC","BadVersion","BadIP","BadName","BadUUID"]
    for (label,change),name in zip(cases,names):
        with connect(port,name) as c:
            tx=query(c); answer(c,tx,change(payload(secret,name))); ensure_denied(c)
        print("PASS reject",label)
    with connect(port,"BadTx") as c:
        tx=query(c); answer(c,tx^1,payload(secret,"BadTx")); ensure_denied(c)
    print("PASS reject wrong transaction")
    with connect(port,"DirectTest") as c:
        tx=query(c); send(c,2,varint(tx)+b"\x00"); ensure_denied(c)
    print("PASS reject direct client without signed forwarding")
    with connect(port,"DirectIP",source="127.0.0.2") as c:
        ensure_denied(c)
    print("PASS reject untrusted physical source")
    with connect(port,"Timeout") as c:
        query(c); ensure_denied(c)
    print("PASS reject missing forwarding response after timeout")

def probe_velocity(java,velocity,backend_port,secret,backend_log):
    """Optional REAL Velocity proxy + Spigot login-phase smoke test."""
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1",0)); proxy_port=reservation.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="skyski-velocity-test-") as tmp:
        path=pathlib.Path(tmp)
        shutil.copyfile(velocity,path/"velocity.jar")
        (path/"forwarding.secret").write_bytes(secret)
        (path/"velocity.toml").write_text(
            f'config-version="2.9"\nbind="127.0.0.1:{proxy_port}"\n'
            'online-mode=false\nforce-key-authentication=false\n'
            'player-info-forwarding-mode="modern"\nforwarding-secret-file="forwarding.secret"\n'
            f'[servers]\nmain="127.0.0.1:{backend_port}"\ntry=["main"]\n'
            '[forced-hosts]\n[advanced]\ncompression-threshold=-1\nlogin-ratelimit=0\n',
            encoding="utf-8")
        log=path/"velocity.log"
        with log.open("wb") as out:
            process=subprocess.Popen([java,"-Xms256M","-Xmx768M","-jar","velocity.jar"],cwd=path,
                stdin=subprocess.PIPE,stdout=out,stderr=subprocess.STDOUT)
            try:
                deadline=time.monotonic()+120
                while time.monotonic()<deadline:
                    if process.poll() is not None:
                        raise RuntimeError("Velocity stopped before startup\n"+log.read_text(errors="replace")[-3000:])
                    try:
                        with socket.create_connection(("127.0.0.1",proxy_port),timeout=.3): break
                    except OSError: time.sleep(.5)
                else: raise TimeoutError("Velocity startup timeout")
                with connect(proxy_port,"ProxySmoke") as c:
                    # Client -> real offline-mode Velocity. The proxy itself generates the
                    # backend Modern Forwarding response; the test never sends one to Spigot.
                    tag,r=recv(c)
                    assert tag==2,f"expected Velocity login finished, got {tag}"
                    forwarded=uuid.UUID(bytes=r.read(16))
                    assert forwarded==uuid.UUID(bytes=hashlib.md5(b"OfflinePlayer:ProxySmoke").digest(),version=3)
                    assert r.str()=="ProxySmoke"
                    send(c,3)
                    marker=f"UUID of player ProxySmoke is {forwarded}"
                    deadline=time.monotonic()+20
                    while time.monotonic()<deadline:
                        if marker in backend_log.read_text(errors="replace"): break
                        if process.poll() is not None: raise RuntimeError("Velocity exited")
                        time.sleep(.2)
                    else:
                        raise AssertionError("Backend never reported real proxy identity\n"+log.read_text(errors="replace")[-3000:])
                    # The backend accepted a signed identity and ran its own pre-login path;
                    # getting all the way to PLAY with a graphical client remains separate.
                    print("PASS real Velocity -> Spigot native authenticated identity path")
            finally:
                if process.poll() is None:
                    try:
                        process.stdin.write(b"shutdown\n");process.stdin.flush();process.wait(timeout=15)
                    except (BrokenPipeError,subprocess.TimeoutExpired):
                        process.terminate()
                        try:process.wait(timeout=10)
                        except subprocess.TimeoutExpired:process.kill();process.wait()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--spigot",required=True,type=pathlib.Path)
    parser.add_argument("--plugin",required=True,type=pathlib.Path)
    parser.add_argument("--velocity",type=pathlib.Path,help="Optional official stable Velocity JAR for genuine proxy smoke test")
    parser.add_argument("--java",default=os.environ.get("JAVA_HOME","")+"/bin/java" if os.environ.get("JAVA_HOME") else "java")
    parser.add_argument("--accept-eula",action="store_true",help="Only use if authorized to accept Minecraft's EULA for this temporary test server")
    args=parser.parse_args()
    if not args.accept_eula: parser.error("Explicit EULA acceptance is required to launch the isolated test.")
    spigot=args.spigot.resolve(strict=True)
    plugin=args.plugin.resolve(strict=True)
    checksum=lambda p:hashlib.file_digest(p.open("rb"),"sha256").hexdigest()
    original=checksum(spigot)
    secret=secrets.token_urlsafe(48).encode("ascii")
    with socket.socket() as s:
        s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="skyski-forwarding-backend-") as tmp:
        path=pathlib.Path(tmp)
        shutil.copyfile(spigot,path/"spigot.jar")
        d=path/"plugins"/"SkyskiModernForwarding"
        d.mkdir(parents=True)
        shutil.copyfile(plugin,path/"plugins"/"SkyskiModernForwarding.jar")
        (d/"forwarding.secret").write_bytes(secret)
        (d/"config.yml").write_text("secret-file: forwarding.secret\ntrusted-proxy-addresses:\n  - '127.0.0.1'\nlogin-timeout-seconds: 4\n")
        (path/"eula.txt").write_text("eula=true\n")
        (path/"server.properties").write_text(f"server-ip=127.0.0.1\nserver-port={port}\nonline-mode=false\nenforce-secure-profile=false\nnetwork-compression-threshold=-1\nlevel-type=minecraft:flat\nview-distance=3\nsimulation-distance=3\nspawn-protection=0\n")
        # Keep all generated world and logs in this temporary directory only.
        log=path/"test.log"
        with log.open("wb") as out:
            process=subprocess.Popen([args.java,"-Xms512M","-Xmx2G","-jar","spigot.jar","nogui"],
                cwd=path,stdin=subprocess.PIPE,stdout=out,stderr=subprocess.STDOUT)
            try:
                deadline=time.monotonic()+300
                while time.monotonic()<deadline:
                    content=log.read_text(errors="replace")
                    if process.poll() is not None: raise RuntimeError("Server stopped before readiness\n"+content[-5000:])
                    if "Done (" in content:
                        assert "Modern forwarding v1 armed" in content, "Plugin failed to arm\n"+content[-5000:]
                        break
                    time.sleep(.5)
                else: raise TimeoutError("server failed to start\n"+content[-5000:])
                print("PASS exact Spigot 26.4 startup and forwarding gate enabled")
                run_cases(port,secret)
                if args.velocity:
                    probe_velocity(args.java,args.velocity.resolve(strict=True),port,secret,log)
            finally:
                if process.poll() is None:
                    try:
                        process.stdin.write(b"stop\n"); process.stdin.flush(); process.wait(timeout=45)
                    except (BrokenPipeError,subprocess.TimeoutExpired):
                        process.terminate()
                        try: process.wait(timeout=15)
                        except subprocess.TimeoutExpired: process.kill();process.wait()
                assert checksum(spigot)==original,"original Spigot JAR unexpectedly changed"
                print("PASS original Spigot JAR unchanged")
if __name__=="__main__": main()
