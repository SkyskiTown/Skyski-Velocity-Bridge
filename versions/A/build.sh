#!/usr/bin/env bash
set -euo pipefail
# Build against a user-supplied, original, BuildTools-produced Spigot 26.4 JAR only.
# Do not redistribute the Spigot JAR, or download a third-party rebuild.
cd "$(dirname "$0")"
SPIGOT_JAR="$(realpath "${1:?Usage: ./build.sh /path/to/spigot-26.4.jar}")"
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAVAC="${JAVA_HOME:+$JAVA_HOME/bin/}javac"
JAR="${JAVA_HOME:+$JAVA_HOME/bin/}jar"
major="$("$JAVA" -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java.specification.version = //p')"
[[ "$major" =~ ^[0-9]+$ && "$major" -ge 25 ]] || { echo 'Java 25 JDK or later required.' >&2; exit 1; }
command -v "$JAVAC" >/dev/null; command -v "$JAR" >/dev/null
rm -rf build
mkdir -p build/deps build/classes build/test-classes
python3 - "$SPIGOT_JAR" <<'PY'
import io,json,pathlib,sys,zipfile
p=pathlib.Path("build/deps")
with zipfile.ZipFile(sys.argv[1]) as outer:
    versions=[n for n in outer.namelist() if n.startswith("META-INF/versions/") and n.endswith(".jar")]
    if len(versions)!=1:
        raise SystemExit("Expected exactly one bundled Spigot implementation")
    inner=outer.read(versions[0])
    with zipfile.ZipFile(io.BytesIO(inner)) as z:
        data=json.loads(z.read("version.json"))
        if (data.get("id"),data.get("protocol_version"),data.get("stable"))!=("26.4",778,True):
            raise SystemExit("Wrong target server version/protocol")
        if "org/bukkit/craftbukkit/CraftServer.class" not in z.namelist():
            raise SystemExit("Target is not a bundled CraftBukkit/Spigot implementation")
    (p/"spigot-server.jar").write_bytes(inner)
    for n in outer.namelist():
        if n.startswith("META-INF/libraries/") and n.endswith(".jar"):
            name=pathlib.PurePosixPath(n).name
            dest=p/name
            if dest.exists():
                raise SystemExit("Duplicate dependency filename")
            dest.write_bytes(outer.read(n))
PY
CP="$(find "$PWD/build/deps" -name '*.jar' -printf '%p:' | sed 's/:$//')"
"$JAVAC" --release 25 -proc:none -cp "$CP" -d build/classes $(find src/main/java -name '*.java')
"$JAVAC" --release 25 -proc:none -cp "build/classes:$CP" -d build/test-classes $(find src/test/java -name '*.java')
"$JAVA" -cp "build/classes:build/test-classes:$CP" org.skyski.forwarding.ForwardingDataTest
"$JAVA" -cp "build/classes:build/test-classes:$CP" org.skyski.forwarding.NettyStartupTest
cp -r src/main/resources/. build/classes/
"$JAR" --create --file build/SkyskiModernForwarding-0.1.0-dev.jar -C build/classes .
sha256sum "$SPIGOT_JAR" build/SkyskiModernForwarding-0.1.0-dev.jar
