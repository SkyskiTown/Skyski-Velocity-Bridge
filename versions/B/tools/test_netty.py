#!/usr/bin/env python3
"""Reproduce test coverage using the exact Spigot-bundled dependencies, no Minecraft launch."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipfile
from build import COMPILE, ROOT, TEST, file_hash


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--java',default='java')
    parser.add_argument('--server',type=Path,required=True)
    parser.add_argument('--plugin',type=Path,required=True)
    parser.add_argument('--velocity',type=Path)
    parser.add_argument('--scratch',type=Path,help='new directory for real proxy test artifacts')
    a=parser.parse_args()
    if bool(a.velocity)!=bool(a.scratch):parser.error('--velocity and --scratch must be supplied together')
    server,plugin=[p.resolve(strict=True) for p in (a.server,a.plugin)]
    before={p:file_hash(p) for p in (server,plugin)}
    if a.velocity:
        a.velocity=a.velocity.resolve(strict=True)
        before[a.velocity]=file_hash(a.velocity)
    with tempfile.TemporaryDirectory(prefix='skyski-netty-validation-') as temp:
        path=Path(temp); classes=path/'classes'; classes.mkdir()
        cp=[plugin,server]
        with zipfile.ZipFile(server) as z:
            for i,info in enumerate(z.infolist()):
                if info.filename.startswith(('META-INF/libraries/','META-INF/versions/')) and info.filename.endswith('.jar'):
                    destination=path/f'{i}.jar'
                    with z.open(info) as src,destination.open('wb') as out:shutil.copyfileobj(src,out)
                    cp.append(destination)
        for dirname in ('libraries','versions','bundler'):
            folder=server.parent/dirname
            if folder.is_dir():cp.extend(sorted(p.resolve() for p in folder.rglob('*.jar') if p.is_file()))
        cp_str=os.pathsep.join(map(str,cp))
        subprocess.run([a.java,str(COMPILE),'-encoding','UTF-8','-proc:none','-source','21','-target','21','-cp',cp_str,
                        '-d',str(classes),*map(str,sorted(TEST.rglob('*.java')))],check=True)
        runtime_cp=os.pathsep.join((str(classes),cp_str))
        subprocess.run([a.java,'-cp',runtime_cp,'town.skyski.forwarding.NettyGateTest'],check=True)
        if a.velocity:
            scratch=a.scratch.resolve();scratch.mkdir(parents=True,exist_ok=False)
            for suffix,extra in [('valid-secret',[]),('wrong-secret',['--wrong-secret'])]:
                subprocess.run([sys.executable,str(ROOT/'tools/test_real_velocity_gate.py'),
                                '--java',a.java,'--classpath',runtime_cp,'--velocity',str(a.velocity),
                                '--scratch',str(scratch/suffix),*extra],check=True)
    for p,h in before.items():
        if file_hash(p)!=h:raise AssertionError('Input changed: '+str(p))
    print('PASS all supplied artifact hashes unchanged',flush=True)

if __name__=='__main__':main()
