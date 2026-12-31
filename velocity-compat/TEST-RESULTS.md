# Development round — 2027-01-01 (UTC+08)

Only the independent new Velocity component was changed. The unmodified A plugin and original Spigot are used on the backend. All runs were local and isolated; no GitHub Actions, production accounts, public listeners or actual external identity providers.

Initial JAR `593986e4616eced849ea764d4a7f1e8bd5a73a4d3f58b459281cbfbdcb1a43c9`: actual negative handshake checks passed. HZL's own 3-session same-IP limit blocked later cases in the first run. Repeating with separate loopback identities did not weaken the HZL limits. Real X25519 transport verified, but HZL's old immediate compression activation caused incompatible login framing.

Updated JAR `83478ea4cb1664849379594caae96e585bf4a0fb6e8afefdd361cbd9b4ca40a5`: compiled with Java 25. The exact tested binaries were for local tests only, not a published release.

| Case | Compression -1 | Compression 256 |
|---|---|---|
| Original Spigot + A armed, status ping | PASS | PASS |
| Original official Velocity + HZL RC + new component started | PASS | PASS |
| Invalid X25519 signature | rejected | rejected |
| Previous challenge replay | rejected | rejected |
| Options ACK before valid response | rejected | rejected |
| Genuine encrypted LOGIN success through unmodified HZL, four independent connections | 4/4 | 4/4 |
| Repaired compression ACK ordering | not applicable | observed PASS |
| HZL entered outpre preregistration flow | PASS | PASS |
| Embedded NanoLimbo 26.4 waiting-area connection | BLOCKED | BLOCKED |
| Registration and actual main-world join | NOT EVALUATED | NOT EVALUATED |
| Wrong/password-correct authentication | NOT EVALUATED | NOT EVALUATED |
| Original input hashes unchanged | PASS | PASS |

All four credential-flow attempts in both configurations successfully reached encrypted LOGIN, then disconnected in CONFIGURATION with `Unsupported client version` from the actual HZL outpre auth backend. No password command reached the waiting area, and no backend credential-authenticated join was observed; the test harness reported failing attempted cases, not successful/failed credential validation. No bypass was added, and the waiting server was not replaced in these tests.

A separate missing-HZL startup check loaded the companion and observed its explicit initialization failure and proxy shutdown (exit 0); startup shutdown ordering may briefly initiate binding and is not a proven complete fail-closed deployment guarantee. Additional denial and lifecycle verification is required.

Original Spigot SHA-256: `bb3e5642c9b4b4fcd06e6e4bdb921d7078dae7fe81e308ecb964cf2cfe856cd5`; original A Jar `91d7ac5bc1b74e0cb93e13a7185d7da5678f38db95392b2962956a718347860d`. Velocity and HZL hashes also verified unchanged. The raw test logs/worlds/DBs and all secret files were excluded from this repo.

Next candidate: separately verify a compatible legitimate 26.4 waiting-area backend without changing HZL or requiring a full Spigot login server. Do not replace the user's production settings without approval.
