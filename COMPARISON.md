# Spigot 26.4 / Velocity Modern Forwarding — cross-validation

2026-12-31 (UTC+08). Experimental baselines only. Do not use on a production server.

## Scope and inputs

Two independent unmodified plugin source snapshots were built locally with the same original BuildTools-produced Spigot 26.4 server (protocol 778), using Temurin JDK 25.0.5.1+2. The server was not rebuilt or patched. Both adapters were built and tested in isolated loopback-only directories. Each test used temporary worlds, an independent random secret and synthetic player identities; no production accounts, keys, configuration or worlds. The operator accepted Minecraft's EULA for the isolated runs. The RC exception covers testing only. No GitHub Actions run was needed.

| Input | SHA-256 |
|---|---|
| Original Spigot 26.4 | `bb3e5642c9b4b4fcd06e6e4bdb921d7078dae7fe81e308ecb964cf2cfe856cd5` |
| Temurin 25.0.5.1+2 Linux x64 JDK archive | `760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0` |
| Official Velocity 4.4.2 build 1 | `14b79bd5d7fb75217d5933ba5582e41b4dcaf67a16e428c6969970430a214b7d` |
| Official HyperZoneLogin 26.10.1-RC-0dcacd49-all | `3f023e766bb1dc44e8389adf8af043ea1fd5a6d9d31af6495296a1966a3eeaf0` |
| Locally built A JAR | `91d7ac5bc1b74e0cb93e13a7185d7da5678f38db95392b2962956a718347860d` |
| Locally built B JAR | `262d8c3f2f97d3fabb06f3f246124cff1fe23009d0716173ba26a412014d31b5` |

These hashes identify the actual artifacts, not a reproducible-build guarantee. Velocity's [GitHub release](https://github.com/PaperMC/Velocity/releases/tag/v4.4.2) had no binary asset; the JAR came from the official [PaperMC Fill stable build API](https://fill.papermc.io/v3/projects/velocity/versions/4.4.2/builds). The [HyperZoneLogin RC](https://github.com/HyperZoneLogin/HyperzoneLogin/releases/tag/26.10.1-RC) was sourced from the author's GitHub release, not a third-party mirror. The 50 Maven runtime dependencies were verified against the checksums embedded in that RC; local caching was necessary due to Java DNS restrictions. JDK came from [Adoptium's official Temurin 25 release repository](https://github.com/adoptium/temurin25-binaries/releases). No third-party binaries are republished here.

## Architecture

| | A — SkyskiModernForwarding | B — SkyskiVelocityModernBridge |
|---|---|---|
| Modern protocol | v1 | v1/v4; rejects v2/v3 |
| Backend integration | Direct Spigot login fields and Bukkit pre-login ticket | Verified modern payload converted to internal Spigot BungeeCord-compatible handshake |
| Spigot setting | settings.bungeecord=false | settings.bungeecord=true |
| Source IP trust | Explicit numeric allowlist | Accepts loopback addresses; loopback-only server bind required |
| Plugin metadata | API version 26.4 | No API version; Spigot warned about legacy material support |
| Compilation on Java 25 | --release 25 | Java 21 source/target, compiled and run with JDK 25 |
| Failure behavior in source | Listener closure/shutdown on initialization failure or disable; pre-login ticket gate | Listener closure/shutdown on failure or disable; experimental-test-only flag |

B does not ask the Velocity proxy to use legacy forwarding on the wire. Nevertheless, enabling the backend BungeeCord setting creates an additional fail-open risk if the plugin is absent from a later boot and the backend is reachable. A also requires firewall/private binding and must not be deployed without failure-mode verification. A touches version-specific native fields, so it may need maintenance on updates. A's Modern v1 does not establish support for secure-profile / signed chat scenarios. B's missing api-version caused actual startup warnings, but this test did not establish a gameplay or vanilla bug-parity difference.

## Results

| Case | A | B |
|---|---|---|
| Build against actual original Spigot | PASS | PASS |
| Built-in protocol tests | 24/24 | 43/43 |
| Netty startup / adapter fixture | PASS | PASS |
| Actual unmodified Spigot startup and forwarding gate | PASS | PASS |
| Valid HMAC, signed name/UUID/texture properties | PASS | PASS |
| Reject wrong HMAC, altered payload, wrong transaction, declined response, invalid IP, mismatched name, unsupported version, nil signed UUID mismatch, timeout | PASS | PASS |
| Reject unconfigured peer 127.0.0.2 before query | PASS | FAIL (query sent; not proof of unauthenticated acceptance) |
| Native status and two separate backend PLAY log-confirmed joins at compression 256 | PASS (2/2) | PASS (2/2) |
| Native uncompressed re-test | PASS (2/2; status ping passed) | PASS (2/2; status ping passed) |
| All source input archive hashes observed unchanged | PASS | PASS |

The first uncompressed run was preserved as a distinct observation: both versions passed the first real join; the immediate second attempt was disconnected during proxy login. The test harness did not initially wait out Velocity's default 3000 ms login rate limit. A's first status ping was also EOF (at immediate readiness). The harness retest adds a readiness wait and 4-second interval only. No plugin source was changed. B's more numerous unit assertions measure a different test suite and are not a ranking metric. B's independent Netty test-double also passed a genuine Velocity positive/negative shared-secret TCP test; those are separate from full Spigot world entry.

## HyperZoneLogin RC

The real RC loaded and initialized the offline-auth, Yggdrasil, safe, profile-skin and embedded NanoLimbo modules in each test proxy; Floodgate was not installed. No external account was used. Both end-to-end 26.4 trials stopped before authentication completion, receiving a clientbound encryption request during LOGIN. The headless client in the initial attempt was not prepared for this stage. The attempted registration and password cases are **blocked/not evaluated** rather than passed or demonstrated password failures.

To disambiguate the client limitation from the adapter, an independent test used no backend connection and no adapter: compare only the first actual protocol-778 encryption packet for native Velocity in online mode vs the RC intercepting an offline test identity. The native request advertised an X25519 DER public key; the RC request advertised an RSA DER public key. The JAR bytecode confirms the protocol-778 Velocity encryption packet uses salt, public key, and authenticating flag with X25519 session-key exchange; the RC's NettyLoginSessionHandler still calls decryptRsa on verify token and shared secret. Neither a valid RSA-to-X25519 login nor a real authenticated backend join was observed on 26.4. This is an upstream login compatibility concern, independent of A/B forwarding. The native online control was disconnected immediately after inspecting the public key; it did not use or verify a real Mojang/Microsoft session.

No production use of the RC is recommended. Older client protocol compatibility, ViaVersion/ViaRewind, actual third-party auth, Floodgate, secure chat, skins from external services, TOTP, account recovery, multi-server switching, concurrency/load, runtime removal, long-duration world/gameplay and bug parity remain unverified.

## Recommendation

Keep A as the preferred direction for a new candidate, subject to further security review: direct Modern v1 forwarding with configurable source restrictions and without enabling legacy backend forwarding, plus B's broader framing tests and investigation of safe v4 support. Do not simply copy B's legacy handshake bridge into A. Resolve/verify the actual HZL protocol-778 login incompatibility first (prefer an official supported release; if a separate HZL compatibility patch is needed, agree on that scope before changing the plugin). Both original versions remain unchanged; no release or deployment is certified.

## Re-running checks

See the root README for the build commands. `comparison/compare.py` is a shared synthetic local protocol/real-process harness, with `probe_hzl.py` containing the attempted RC workflow (not a validated authentication client). It needs independently verified inputs and --accept-eula. Use entirely new scratch directories. For the RC experiment, supply a disposable generated HZL settings directory (ready=true, default outpre/30066, no production credentials) and verified RC dependency cache. `probe_hzl_encryption.py` is the separate pre-authentication public-key algorithm probe; it requires Python cryptography. It does not authenticate an online account or implement a login bypass. Keep generated configuration, secrets, databases, logs, worlds, Java runtime and downloaded JARs outside Git.

The test records are summarized as structured outcomes, not raw logs. Test identifiers and secret values are not published.
