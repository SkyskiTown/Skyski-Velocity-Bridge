#!/usr/bin/env python3
"""Build from operator-supplied, already trusted Spigot jars; no network downloads."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
MAIN = ROOT / 'src/main/java'
TEST = ROOT / 'src/test/java'
COMPILE = ROOT / 'tools/Compile.java'

def run(java, *args):
    subprocess.run([java, *map(str, args)], check=True)

def file_hash(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()

def core_test(java, tmp):
    out = tmp / 'test-classes'
    out.mkdir()
    run(java, COMPILE, '-encoding', 'UTF-8', '-source', '21', '-target', '21', '-d', out,
        MAIN / 'town/skyski/forwarding/LoginGate.java',
        TEST / 'town/skyski/forwarding/LoginGateTest.java')
    run(java, '-cp', out, 'town.skyski.forwarding.LoginGateTest')

def build(args, tmp):
    server = args.server.resolve(strict=True)
    before = file_hash(server)
    cp = [server]
    # Some Spigot distributions are bundler jars with nested server/library jars.
    extracted = tmp / 'embedded'
    extracted.mkdir()
    with zipfile.ZipFile(server) as z:
        for index, info in enumerate(z.infolist()):
            if info.filename.startswith(('META-INF/libraries/', 'META-INF/versions/')) and info.filename.endswith('.jar'):
                dest = extracted / f'{index}.jar'
                with z.open(info) as src, dest.open('wb') as out:
                    import shutil
                    shutil.copyfileobj(src, out)
                cp.append(dest)
    # Only known server dependency directories and explicitly supplied jars.
    for name in ('libraries', 'versions', 'bundler'):
        d = server.parent / name
        if d.is_dir():
            cp.extend(sorted(p.resolve() for p in d.rglob('*.jar') if p.is_file()))
    cp.extend(p.resolve(strict=True) for p in args.dependency)
    cp = list(dict.fromkeys(cp))
    import os
    classes = tmp / 'plugin-classes'
    classes.mkdir()
    run(args.java, COMPILE, '-encoding', 'UTF-8', '-proc:none', '-source', '21', '-target', '21',
        '-classpath', os.pathsep.join(map(str, cp)), '-d', classes,
        *sorted(MAIN.rglob('*.java')))
    resources = ROOT / 'src/main/resources'
    out = args.output.resolve()
    if out == server or out in cp:
        raise ValueError('Refusing to overwrite a supplied build/dependency')
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        raise FileExistsError(f'Refusing overwrite: {out}')
    with zipfile.ZipFile(out, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for source in (classes, resources):
            for f in sorted(source.rglob('*')):
                if f.is_file():
                    z.write(f, f.relative_to(source).as_posix())
    with zipfile.ZipFile(out) as z:
        if z.testzip() is not None or 'plugin.yml' not in z.namelist():
            raise ValueError('JAR verification failed')
    if file_hash(server) != before:
        raise RuntimeError('Server JAR changed unexpectedly')
    print(f'Original Spigot SHA-256 unchanged: {before}')
    print(f'EXPERIMENTAL JAR: {out} (SHA-256 {file_hash(out)})')
    print('Not a production release; real integration acceptance required.')

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--java', default='java', help='JDK java launcher; JDK 25+ for actual 26.4 dependencies')
    p.add_argument('--server', type=Path, help='trusted locally-built Spigot 26.4 server JAR; omit for core tests only')
    p.add_argument('--dependency', type=Path, action='append', default=[], help='explicit trusted dependency JAR, if needed')
    p.add_argument('--output', type=Path, default=ROOT/'build/SkyskiVelocityModernBridge-0.1.0-dev.jar')
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix='skyski-bridge-') as d:
        tmp = Path(d)
        core_test(args.java, tmp)
        if args.server:
            build(args,tmp)
        else:
            print('Core tests only: no Spigot adapter compilation or JAR produced.')

if __name__ == '__main__':
    main()
