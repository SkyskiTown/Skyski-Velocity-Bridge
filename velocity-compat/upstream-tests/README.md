# Verification of the upstream HyperZoneLogin Weekly build

This is an isolated test of the original A Spigot bridge and the official upstream plugins. **Do not deploy the experimental bridge based on these tests alone.** The old RC-specific companion in `../` is deliberately not installed. No additional waiting-area process is required for the tested versions: the official Weekly contains HzLimbo. All listeners are on loopback; no production files or accounts are used.

## Reproduction

1. Obtain the exact published binaries listed in [RESULTS.md](RESULTS.md) through their author-controlled release pages and verify the SHA-256 digests. Use normal Velocity, not the CTD flavor.
2. Run the included original A build on a verified copy of the original Spigot 26.4 JAR with Java 25. Do not use the original production directories. Prepare HyperZoneLogin's **fresh generated** test configuration from an isolated Velocity instance. Enable `ready=true` in `start.conf` only in that instance after inspecting its defaults; keep `outpre`, `backend-hzlimbo=true` and loopback auth host enabled. Use only SQLite/test DB and fresh secret. Do not copy a production configuration or DB. Obtain each runtime library specified in the Weekly JAR's `META-INF/hzl/runtime-dependencies.properties` from Maven Central, verify the 47 embedded checksums, and cache it under the filename formed by `group:artifact:version.jar` lowercased with colons and dots replaced by hyphens (the Weekly loader's cache naming).
3. Run Python 3 with `cryptography` using the disposable inputs. Explicit EULA acceptance by the operator is required before running.

```sh
python3 velocity-compat/upstream-tests/integration_weekly.py --version A \
  --java /path/to/jdk25/bin/java --server /path/to/spigot-26.4.jar \
  --plugin /path/to/A.jar --velocity /path/to/velocity-4.4.2.jar \
  --hzl /path/to/HyperZoneLogin-26.W52.2-WEEKLY-12d55c6a-all.jar \
  --hzl-config /path/to/fresh-generated-hzl-config \
  --hzl-deps /path/to/verified-weekly-cache \
  --scratch /path/to/new-test-dir --accept-eula --compression 256 \
  --via /path/to/ViaVersion-5.13.2.jar /path/to/ViaBackwards-5.13.2.jar /path/to/ViaRewind-4.2.1.jar \
  --protocols 779 766
```

Repeat with `--compression -1` and omit `--via`/`--protocols` for the native-only test. For the legacy waiting-area limitation, add protocol IDs `47 5`, whose credential cases are expected to be blocked before authentication. The script uses fresh loopback source IPs so HZL's IP limits remain enabled; successful authentication requires a real backend join log rather than merely a waiting-area JoinGame. Output is experimental test evidence, not a security certification. The original tests and A/B code remain unchanged. Do not publish generated DBs, logs, worlds, secrets, or downloaded third-party binaries.
