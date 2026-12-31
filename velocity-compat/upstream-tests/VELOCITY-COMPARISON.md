# Velocity core 4.4.1 vs 4.4.2 — isolated comparison, 2027-01-01 (UTC+08)

## Decision criteria

The operator did **not** require the latest Velocity core. Compare stable core releases by actual compatibility and documented security changes. Plugin selection remains latest compatible official formal release first, with an author-published prerelease only when needed and approved. Do not upgrade Spigot, weaken Modern Forwarding, deploy production changes, or start paid Actions jobs.

## Verified inputs

- [Velocity v4.4.1 release](https://github.com/PaperMC/Velocity/releases/tag/v4.4.1), stable build 1, verified PaperMC download API: https://fill.papermc.io/v3/projects/velocity/versions/4.4.1/builds . Artifact `velocity-4.4.1-1.jar`, 42,533,598 bytes, release commit `5138b837334144ed45e0584ac96f87c174b7883d`, SHA-256 `b42e65870c967e066c4ec464fcebfa115658facb676e0cce6077116b094e0b78`.
- [Velocity v4.4.2 release](https://github.com/PaperMC/Velocity/releases/tag/v4.4.2), stable build 1, official PaperMC download API, release commit `3d6e9690ffdde2d7a995a10a5a927ae1516c897d`, SHA-256 `14b79bd5d7fb75217d5933ba5582e41b4dcaf67a16e428c6969970430a214b7d`, from the previous completed run.
- Identical remaining binaries: original user-built Spigot 26.4, A bridge, HZL Weekly `26.W52.2-WEEKLY-12d55c6a-all`, ViaVersion 5.13.2, ViaBackwards 5.13.2, ViaRewind 4.2.1 (test candidate). Exact hashes in [RESULTS.md](RESULTS.md). Java 25 Temurin 25.0.5.1+2. No RC-specific companion or PicoLimbo. All input binary hashes matched after shutdown. No third-party JARs uploaded.

## Results

4.4.1 was run locally with the published integration fixture: fresh isolated loopback-only instances with generated secrets and synthetic offline players, both without compression/Via and with compression 256 plus the three Via plugins. Compared to the previously completed 4.4.2 runs from the same project using the same cases, inputs and configuration. The 4.4.2 raw test fixture initially used shorter timeout for one earlier native-only test but all final reported cases passed. No new 4.4.2 run was necessary; no load or performance benchmark is claimed.

| Check | Velocity 4.4.1 | Velocity 4.4.2 |
|---|---|---|
| Native Spigot 26.4 status & A armed | PASS | PASS |
| Official HZL and internal HzLimbo startup | PASS | PASS |
| Malformed X25519 signature, replay, early ACK denied | PASS (both configurations) | PASS (both configurations) |
| Native, no Via, compression -1 | 12/12 cases | 12/12 cases |
| Combined Via stack, compression 256 | 23/23 cases | 23/23 cases |
| Native 26.4, Via 26.4.1, Via 1.20.6 register / wrong password denied / correct password | PASS | PASS |
| Actual main-world joins in finalized full runs | 8 | 8 |
| 1.8.9 and 1.7.10 pre-auth waiting area | Blocked by HZLimbo | Blocked by HZLimbo |

4.4.1's extra legacy pre-auth probe used its actual proxy + HZL + Via processes, but did not start a main backend. Native 26.4 (778) reached the waiting area as a positive control. Both 1.8.9 (47) and 1.7.10 (5) were rejected with actual upstream log `Unsupported client version (1.20.2+ required)`. A first attempt to probe a server from a separate execution process encountered connection refusal and was discarded as inconclusive. The same-process probe is the reported evidence. The already completed 4.4.2 legacy tests used actual full environments and showed the identical upstream rejection; credential decisions for these older protocols were **not** reached. Modern Forwarding's separate official 1.13 limit remains in force. Neither change of Velocity core fixes the HZLimbo lower-version limitation.

## Recommendation and scope

The official HZL Weekly notes explicitly mention 4.4.1. Both stable versions passed equivalent isolated offline cases. PaperMC [describes v4.4.2](https://github.com/PaperMC/Velocity/releases/tag/v4.4.2) as a recommended security update and lists changing native compression/encryption to crumple and state-transition packet handling fixes. Therefore **recommend 4.4.2 as the candidate**, not because it is the newest but because observed compatibility is equal and the documented security revision favors it. 4.4.1 remains a proven compatibility comparison, not the default for production; do not ignore the upstream security update. Neither offline result certifies production security, long-run stability, gameplay parity, Mojang/Yggdrasil/Floodgate authentication, or all protocols. No deployment or release was made. ViaVersion's warning about exploitable 1.20.5–1.21.4 vanilla protocol versions remains relevant.

Reproduce the full tests from [README.md](README.md), changing only `--velocity` to the respective verified stable build. The extra 1.7/1.8 restriction can also be observed in the full suite by adding protocols 47 and 5; those credential cases are expected to fail before authentication. See [structured comparison](velocity-comparison.json). No new branch or Actions workflow; original jars and source unchanged.
