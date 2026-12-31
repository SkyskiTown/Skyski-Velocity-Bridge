# Skyski HyperZoneLogin 26.4 Compatibility (experimental)

**Do not deploy.** Velocity-side companion to the original A Spigot component in `versions/A`. It addresses the audited RC's outdated login transport, independently of the original plugin JAR. No password checks, account selection, profile verification or login-state decisions are replaced. Nothing is bundled from HZL or Velocity. The original A/B baselines have not been edited.

> **Historical RC-only experiment.** The official HyperZoneLogin Weekly W52 supports 26.4 and includes HzLimbo. The [new upstream retest](upstream-tests/RESULTS.md) passed actual offline registration/login with only the A backend bridge, without this companion. Keep this historical code for audit; do not install it alongside the Weekly. No formal release is approved.

## Tested input pins

- Java 25 (Temurin 25.0.5.1+2).
- Velocity 4.4.2 stable, build 1, SHA-256 `14b79bd5d7fb75217d5933ba5582e41b4dcaf67a16e428c6969970430a214b7d`.
- Author's HyperZoneLogin 26.10.1-RC-0dcacd49-all, SHA-256 `3f023e766bb1dc44e8389adf8af043ea1fd5a6d9d31af6495296a1966a3eeaf0`. RC is explicitly for isolated testing only.
- Spigot 26.4, exact user-built original from comparison report, A baseline plugin.

## What this component does

- Initializes only with exact pinned official releases; refuses incompatible or missing HZL. Uses HZL's existing pre-login event and carefully resolves the audited private implementation symbols, rather than modifying the original JAR or loading a Java agent.
- For protocol 778, replaces the old RSA transport challenge with the native Velocity X25519 session-key exchange. Validates the challenge transcript and keeps HZL's original online/offline mode. Waits for the protocol-specific encryption acknowledgement before enabling the directional cipher, then delegates to the original HZL authentication continuation without duplicating the legacy cipher setup.
- Corrects premature compression setup in the audited outpre flow: the compression flag is attached to login success, and the codec is activated on the client login acknowledgement. The normal native compression path is not replaced. Non-778 clients are not intentionally modified.
- Fails closed on malformed/unexpected messages, invalid transcript and timeout. Denies native 778 pre-login when the expected HZL injection is missing; the startup check requests a proxy shutdown on absent/incompatible HZL.

The dependency uses private HZL internals and a version-specific Velocity implementation rather than a supported stable extension API. Future releases need independent verification. No active production deployment or public release is approved. A formal security audit, authentication tests, unsupported-version cases, other plugins, real online and external account flows, and shutdown/race stress tests remain necessary.

## Build

Use absolute paths and verified input files. No dependency downloads or CI are performed by this script.

```sh
export JAVA_HOME=/path/to/jdk-25
bash velocity-compat/build.sh /path/to/velocity-4.4.2-1.jar
bash versions/A/build.sh /path/to/original-spigot-26.4.jar
```

Two independent JARs: place the first in a **disposable** Velocity instance alongside the exact HZL RC; place A in a disposable Spigot server. Do not copy production configuration or secrets. Use only loopback for all listeners. The integration test uses clean directories, generated secrets, and a separate loopback address for each synthetic session so HZL's default IP limit is not disabled. Requires Python 3 and the `cryptography` library for the independent test client. The test helpers shipped with the comparison's B baseline are used only as Python protocol fixtures, not as the server plugin.

```sh
python3 velocity-compat/tests/integration.py --version A \
  --java "$JAVA_HOME/bin/java" --server /path/to/original-spigot-26.4.jar \
  --plugin /path/to/A.jar --velocity /path/to/velocity.jar \
  --hzl /path/to/hzl-rc.jar --compat /path/to/compat.jar \
  --hzl-config /path/to/generated-test-only-hzl-conf \
  --hzl-deps /path/to/verified-hzl-runtime-dependencies \
  --scratch /path/to/new-isolated-directory --accept-eula --compression 256
```

Only supply `--accept-eula` after the operator accepts Minecraft's EULA for that isolated run. The HZL config target must use generated local defaults, with `ready=true` and `outpre` mode; no production DB, secrets or private settings. For the cache, obtain only the official embedded-manifest pinned Maven artifacts and check each digest; do not insert unverified files.

## Current result

See [development test report](TEST-RESULTS.md). The X25519 and compression changes passed real 26.4 LOGIN through the unchanged HZL binary. Complete offline registration and login remain blocked because HZL's embedded NanoLimbo rejects protocol 778 in CONFIGURATION. That is not a credential failure and cannot be claimed as an authenticated world join.

## License

This new independent compatibility component is licensed AGPL-3.0-only; see [LICENSE](LICENSE). HyperZoneLogin is an independent AGPL-3.0 upstream project: <https://github.com/HyperZoneLogin/HyperzoneLogin>. Nothing changes the license status or scope of the separate A/B baselines. This component is developed independently, not an official plugin of either upstream. No third-party JARs or raw runtime artifacts are redistributed.
