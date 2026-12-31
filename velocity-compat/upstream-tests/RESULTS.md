# Official upstream compatibility retest — 2027-01-01 (UTC+08)

**Result: use the official Weekly with the original A bridge as the candidate architecture.** The RC-specific experimental Velocity companion and PicoLimbo were not installed in any of these tests. Weekly is a prerelease, explicitly authorized for testing when no compatible formal HZL release exists. Do not deploy this experimental code on a production server merely because these cases passed.

## Author-controlled sources and exact SHA-256 pins

| Binary | Source | SHA-256 |
|---|---|---|
| HyperZoneLogin `26.W52.2-WEEKLY-12d55c6a-all` (normal, not CTD) | [official W52](https://github.com/HyperZoneLogin/HyperzoneLogin/releases/tag/weekly-2026.W52) | `afea06c47e7c824a8c0323a7b479bc0b5f72c6f7e0de8ecba34fa51a13cbbee3` |
| ViaVersion 5.13.2 | [official release](https://github.com/ViaVersion/ViaVersion/releases/tag/5.13.2) | `89272f936bc2248a0329a35962f1d8ef56ce0fb4f1bab203ecb6145502f4dc00` |
| ViaBackwards 5.13.2 | [official release](https://github.com/ViaVersion/ViaBackwards/releases/tag/5.13.2) | `5fa205c1fc9d2c87553bae9ef6f97a1519f4c17c71b5438ae58a46ac0e600dc0` |
| ViaRewind 4.2.1 (compatibility candidate only) | [official release](https://github.com/ViaVersion/ViaRewind/releases/tag/4.2.1) | `6a3e948325025d521c881fc1be55aca4069ad58e1e8eca00aea90f0c2d4f74a6` |
| ViaRewind 5.0.0 (downloaded/verified only, not executed) | [official release](https://github.com/ViaVersion/ViaRewind/releases/tag/5.0.0) | `e01335340551b95b9f05efbe2cf3707f6fe590735a0757e8e10832acf4cb456f` |
| Original Velocity 4.4.2 stable build 1 | [official release](https://github.com/PaperMC/Velocity/releases/tag/v4.4.2) | `14b79bd5d7fb75217d5933ba5582e41b4dcaf67a16e428c6969970430a214b7d` |
| Original user-built Spigot 26.4 | Original comparison input | `bb3e5642c9b4b4fcd06e6e4bdb921d7078dae7fe81e308ecb964cf2cfe856cd5` |
| Original A adapter | Original comparison artifact | `91d7ac5bc1b74e0cb93e13a7185d7da5678f38db95392b2962956a718347860d` |

Five newly downloaded GitHub binaries were individually checked against author release API asset SHA-256 and size. All 47 HZL runtime dependencies were checked against their release-embedded checksums. The old HZL RC, original A and B, original Spigot and Velocity inputs remain unmodified. Java: Temurin 25.0.5.1+2. No third-party binary is redistributed here. The upstream Weekly release notes explicitly list removal of NanoLimbo and 26.4 support with Velocity 4.4.1; actual tests here use the newer 4.4.2. ViaVersion and ViaBackwards 5.13.2 are their latest GitHub formal releases, also pinned on official Hangar at the time of checking. ViaRewind 5.0.0 is a formal release but its author explicitly requires ViaVersion and ViaBackwards 5.13.3 snapshots. The older 4.2.1 was tested to avoid replacing the working stable Via pair with unsupported dependencies. It is not a recommendation to deploy 4.2.1 to support 1.7/1.8, as those versions fail at the upstream waiting area independently of ViaRewind.

## Final local results

All cases were run with actual Java server processes and independent synthetic protocol clients over loopback, with disposable worlds and passwords. The original bridge A uses Modern Forwarding with a test-only secret. A successful credential case requires an actual Spigot `joined the game` event for that test identity, not merely entering the waiting area.

| Check | 26.4 native, compression -1, no Via | 26.4 + Via, compression 256 | 26.4.1 + Via, compression 256 | 1.20.6 + Via, compression 256 |
|---|---|---|---|---|
| Official HzLimbo waiting area with unauthenticated user kept out of main world | PASS | PASS | PASS | PASS |
| Register and confirmed main-world join | PASS | PASS | PASS | PASS |
| Wrong password kept out of main world | PASS | PASS | PASS | PASS |
| Correct password and confirmed main-world join | PASS | PASS | PASS | PASS |

- Native-only corrected run: **12/12 cases passed**, 2 actual main-world entry events. Invalid X25519 signature, replay, and early encryption options all rejected.
- Combined final retest: **23/23 cases passed**, 6 actual main-world entry events. All three Via plugins loaded and registered protocols. The same three negative X25519 cases passed. Original input SHA-256 unchanged. 26.4.1 is protocol 779, 26.4 is 778, 1.20.6 is 766.
- Two earlier independent combined runs each attempted four credential-flow cases for 1.8.9 (47) and four for 1.7.10 (5). All were blocked before waiting-area authentication (actual proxy log: `Unsupported client version (1.20.2+ required)`). There were no authenticated main-world joins for those protocols. The results are **not** proof of a successful password denial, since the commands never reached the waiting area. The official [Velocity forwarding documentation](https://docs.papermc.io/velocity/player-information-forwarding/) also describes a separate 1.13 minimum for Modern Forwarding. No legacy downgrade, auth bypass, or external waiting-area replacement was attempted. Other protocols below 1.20.2 were not directly tested.
- ViaVersion 5.13.2 logged a warning about known exploitability of vanilla protocol versions 1.20.5 through 1.21.4. Successful local 1.20.6 auth does not certify those versions safe for production. Do not adjust packet limits or disable safety protection just to pass compatibility tests.

## Test-fixture corrections and remaining limitations

The first 26.4 Weekly runs entered HzLimbo and wrote a registration record, then timed out when transitioning to the main world. The synthetic client's old start-configuration packet ID was wrong (`0x76` vs `0x79` in 26.4; cross-checked against the exact Velocity StateRegistry). After correction the uncompressed run passed. The first compressed combined retest registered and connected to the real backend but the client timed out prematurely with a short configuration timeout; the correct-password case and both newer/older Via clients passed. The final compressed retest allows up to 15 seconds for configuration, then restores its short PLAY polling timeout. It passed all cases. These are explicit test-harness fixes; no server or plugin binary was patched to make these tests pass. The original RC results remain valid for that old binary because its waiting-area disconnect happened before the relevant PLAY switch.

The registered test identities and real backend joins validate the offline authentication path only. They do not certify protocol correctness for all versions, gameplay, gameplay bugs/mechanics, load/race resistance, security audit, Mojang/third-party Yggdrasil accounts, Floodgate, or actual graphical clients; these need separate review. Automatic external lookups failed in the isolated network; no actual external authentication accounts were used. The final checks did not use GitHub Actions. No original repository, production server, Google Drive file, or dependency artifact was modified. The RC-specific companion's code is retained as historical experimental source and should not be deployed with this Weekly (its exact version pins are intentional); the original A/B license status remains unchanged. No release JAR has been published.
