#!/usr/bin/env bash
set -euo pipefail

VELOCITY="$(realpath "${1:?Usage: build.sh /path/to/verified/velocity-4.4.2-1.jar}")"
cd "$(dirname "$0")"
JAVA_HOME="${JAVA_HOME:?Set JAVA_HOME to JDK 25}"
[[ "$(sha256sum "$VELOCITY" | cut -d' ' -f1)" == 14b79bd5d7fb75217d5933ba5582e41b4dcaf67a16e428c6969970430a214b7d ]] || { echo 'Unsupported Velocity JAR'; exit 1; }
mkdir -p build/classes
"$JAVA_HOME/bin/javac" --release 25 -proc:none -cp "$VELOCITY" -d build/classes $(find src/main/java -name '*.java')
cp -r src/main/resources/. build/classes/
"$JAVA_HOME/bin/jar" --create --file build/SkyskiHZLCompat-0.1.0-dev.jar -C build/classes .
sha256sum build/SkyskiHZLCompat-0.1.0-dev.jar
