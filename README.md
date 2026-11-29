# parrot-check

A differential test bench for protocol mimicry. It gives the real thing and the imitation the same stimulus on
one machine, records what each puts on the wire, and reports field by field where they differ.

Two cases are covered:

- a client that presents a Chrome TLS fingerprint (Xray with the uTLS `chrome` profile), compared with real
  Chromium builds: the ClientHello, the TLS records of the first flight, and the opening HTTP/2 frames;
- a server that presents itself as a Minecraft server (Xray's XMC finalmask), compared with a vanilla Minecraft
  server: 25 probes sent before login.

Everything runs on loopback. The collectors start the programs under test themselves, inside a network namespace
without a default route, and no command takes a remote address. The vanilla Minecraft server is the one process
that runs in the host network; see [Minecraft bench](#minecraft-bench).

The name follows uTLS, which calls an imitated fingerprint a parrot, and "The Parrot is Dead" (Houmansadr,
Brubaker and Shmatikov, 2013), which showed imitations failing on details of this kind.

## Results in this repository

`data/` holds the raw samples of one run (2026-11-28 UTC, one Linux host) and of two more Minecraft targets
probed the next day, `results/` the tables computed from them. `tests/test_baseline.py` recomputes every table
from the samples, so the two cannot drift apart.

### Chrome fingerprint

30 samples per arm, one fresh process per sample, first connection only. No launch had to be repeated.

| Xray build | uTLS `chrome` profile | ClientHello against the same Chromium version | ClientHello against Chromium 158 |
|---|---|---|---|
| v26.3.27, v26.10.31 | Chrome 133 | 0 of 45 fields differ (29 constant and equal, 16 varying with no difference detected) | 5 constant differences and the record length distribution |
| main at `ded8443` (same uTLS pin as v26.11.9) | Chrome 155 | extension `12e0` is missing, which shows as 3 constant differences (the extension, the extension set, the number of fixed positions) and the record length distribution | same as left |

- The five differences of the 133 profile against Chromium 158 are the ones Chromium 133 itself shows against
  158: the signature algorithm list (158 adds a GREASE value and `0904`, `0905`, `0906`), extensions `12e0` and
  `ca34`, and with them the extension set and the number of fixed positions.
- Extension `12e0` depends on how Chromium is launched. Chrome for Testing 153, 155 and 158 send it when started
  with default flags. The headless shell and a Playwright launch do not, and neither did 155 and 158 started with
  `--disable-field-trial-config` (three launches each, not part of the sample files). Whether Google Chrome
  release builds send it was not measured here; the JA4 strings quoted in XTLS/Xray-core#7131 show one Google
  Chrome 155 capture with the same 17 extensions as the uTLS 155 profile.
- With `fingerprint` unset, the TLS arm sends the same ClientHello shape as with `chrome`.

After the handshake, every Xray arm that speaks HTTP/2 differs from every Chromium build in the same four
connection-level fields. This includes the page fetches a REALITY client makes when the server fails
authentication.

| Field | Chromium 153 to 158 | Xray |
|---|---|---|
| SETTINGS | `1:65536,2:0,4:6291456,6:262144` | `2:0,4:4194304,5:1048576,6:10485760` (`5:16384` in v26.3.27) |
| WINDOW_UPDATE increment | 15663105 | 1073741824 |
| Priority on the first HEADERS | exclusive, depends on 0, weight 256 | none |
| Pseudo-header order | `:method,:authority,:scheme,:path` | `:authority,:method,:path,:scheme` |

These four are inside TLS: only the endpoint that terminates the connection sees them. What an on-path observer
sees of the first flight, the record sizes and how the frames are split over records, is the same for Xray and
Chromium 153 to 158. Chromium 133 differs from both: it sends one extra SETTINGS entry with a random identifier,
which makes its first record 93 bytes instead of 87.

Two more observations from the same tables:

- The order of the regular request headers is different in every one of the 30 Xray samples and constant in
  Chromium. The tables mark it `scope=request` and leave it out of the summary counts, because the two sides
  do not send the same kind of request.
- VLESS over TLS without XHTTP (`tls-tcp`) negotiates `h2` in ALPN and then sends no HTTP/2 preface.

The same Chromium 153 build was sampled in four launch modes. Headful and `--headless=new` show no constant
difference from each other. The headless shell sends neither `12e0` nor `ca34`. A Playwright launch does not send
`12e0`. A reference ClientHello therefore depends on how the browser was started, not only on its version.

### Minecraft server

Three rounds of 25 probes against each target. Every cell was the same in all three rounds.

| Target | Probes answered like vanilla 26.3 | Probes answered differently |
|---|---|---|
| Xray main at `ded8443`, XMC in password mode | 6 | 19 |
| XTLS/Xray-core#7456 at `536a075` | 9 | 16 |
| XTLS/Xray-core#7456 at `5c5c49d`, probed 2026-11-29 | 9 | 16 |
| XTLS/Xray-core#7456 at `130a3e0`, probed 2026-11-29 | 9 | 16 |

The three heads of the pull request answer every probe alike. Their 16 remaining differences fall into five
groups. `results/minecraft-signatures.tsv` has the full responses.

- Timeouts, 5 probes. Vanilla closes after 30 seconds when the client goes silent after the handshake, after
  login start, after sending an HTTP request, or without sending anything. XMC closes after 60. After login
  start, vanilla sends `multiplayer.disconnect.slow_login` before closing and XMC does not. The 60 seconds are
  Xray's inbound handshake policy at its default; XMC's own limit is two minutes. On `5c5c49d` and `130a3e0` a silent
  connection closed after 20 seconds with `policy.levels.0.handshake` set to 20 and after 120 with 150 (one
  connection each, not part of the observation files).
- Legacy server list ping, 2 probes. Vanilla answers `FE 01` and `FE` with a legacy kick packet and closes. XMC
  sends nothing and closes after 60 seconds.
- Status, 4 probes. With nobody online vanilla has no `sample` key under `players`; the pull request sends
  `"sample":[]`. Vanilla ignores a second status request, XMC answers it again. Vanilla closes right after the
  pong, XMC keeps the connection until its timeout.
- Errors during login, 4 probes. For an invalid player name, an over-long name, a second login start, and a key
  response that does not decrypt, vanilla sends `disconnect.genericReason` with a fixed text for each case and
  then closes. XMC closes without it.
- Protocol version, 1 probe. A login with protocol 767 (1.21.1) is rejected by vanilla 26.3 with
  `multiplayer.disconnect.incompatible`; the pull request answers it with an encryption request.

### What these results do not cover

- One host, one date. Verdicts that rest on a p value hold for this batch of samples only.
- Chrome for Testing builds, not Google Chrome release builds, and only on Linux.
- The first connection of a fresh process: no resumption, no later connections, no HTTP/3.
- Nothing after the first request: no reaction to HelloRetryRequest, alerts, GOAWAY or idle timeouts.
- XMC in password mode only, and only before login. Yggdrasil mode, the traffic after login and the XMC client
  were not measured. The vanilla server ran with default `server.properties` apart from the listen address, the
  whitelist and a flat world.
- Loopback only, so no latency and no path effects.

## How a verdict is reached

Each sample is reduced to named fields. Values that Chrome randomizes on purpose are replaced by a token (GREASE)
or split into what is stable and what is not: the extension set and the extension order are separate fields,
and so are a key share's group and its length.

A field that is constant on both sides is compared directly: `same` or `differs`.

A field that varies on either side cannot be compared sample by sample, so the two sets of values are compared as
distributions with an exact permutation test on total variation distance. Nothing is drawn at random. The
threshold is 0.01 divided by the number of varying fields in that comparison. The verdicts are `ref-fixed` (the
reference is constant, the other side varies), `mimic-fixed` (the reverse), `dist-differs` (both vary, differently)
and `undetected` (both vary and this many samples show no difference). `undetected` is not `same`.

Two controls decide whether the tables are written at all. Each reference arm is split into odd and even runs
and compared with itself, and must show no difference. curl is compared with Chromium and must show constant
differences. If either fails, `report` exits without output.

For Minecraft, a probe's signature is the canonical response, how the connection ended (`fin`, `rst`, or `open`
when the 75 second window ran out), and the whole seconds between the last byte sent and the close. A cell gets
a verdict only when all rounds agree.

## Running it

Linux with `unshare` (util-linux), `ip` (iproute2), `openssl`, `curl`, `xvfb-run`, and Python 3.11 or newer.
Unprivileged user namespaces must be enabled. The package has no Python dependencies; the tests need `pytest`,
and the optional Playwright arm needs `playwright`.

```
python3 -m pytest
```

### Chrome bench

```
python3 -m parrot_check.collect --out out --samples 30 \
    --chromium 155=/path/to/chrome-155/chrome --chromium 158=/path/to/chrome-158/chrome \
    --xray v26.11.9=/path/to/xray
python3 -m parrot_check.report \
    --samples out/hello-samples.json --samples out/session-samples.json \
    --base 158 --same v26.11.9=155 --out-dir out
```

`--chromium LABEL=PATH` adds a headful arm for one build. `--variants LABEL` also samples that build with
`--headless=new`, with `--headless-shell PATH` as the headless shell, and with `--playwright` through Playwright.
`--xray LABEL=PATH` adds five arms for one Xray binary: REALITY and TLS, each over TCP and over XHTTP, with the
`chrome` fingerprint, and TLS over TCP with the fingerprint unset.

`--base` names the Chromium build that every arm is compared with. `--same` says which Chromium build an Xray
binary's profile claims to be, and adds a comparison with that build. The first tells how far behind the profile
is, the second whether it was copied correctly.

`collect` re-executes itself under `unshare -rn` and checks that the namespace has only `lo` and a dummy
interface and no default route before it starts a browser.

Use enough samples. With 4 per arm the negative control failed in a trial run: two of Chromium's shuffled
extension orders agreed in one position by chance, which made that position look fixed in one half of the
samples. The checked-in run used 30 per arm.

### Minecraft bench

```
python3 -m parrot_check.mcscan xmc --xray pr=/path/to/xray --out out/xmc.json
python3 -m parrot_check.mcscan report \
    --vanilla data/minecraft/vanilla-26.3.json --xmc out/xmc.json --out-dir out
```

`xmc` starts each Xray binary as an XMC server in password mode inside a namespace without a default route and
probes it there. `report` takes `--xmc` more than once. The checked-in `data/minecraft/vanilla-26.3.json` can
serve as the reference, so a vanilla server is only needed to record a new one:

```
python3 -m parrot_check.mcscan vanilla --java /path/to/java --jar /path/to/server.jar \
    --dir /path/to/server-directory --out out/vanilla.json
```

The vanilla server needs the host network: without access to Mojang's services its status response lacks
`enforcesSecureChat`. `vanilla` therefore refuses to start unless `server.properties` has `server-ip=127.0.0.1`,
and it reads the JVM's TLS debug log to list every host the server contacted. A host outside
`minecraftservices.com` and `mojang.com` discards the run. You prepare the server directory and accept the EULA
in `eula.txt` yourself. The server jar is not part of this repository.

## Layout

| Path | Contents |
|---|---|
| `parrot_check/clienthello.py` | ClientHello parsing and reduction to fields |
| `parrot_check/compare.py` | constant and varying fields, the exact permutation test, verdicts |
| `parrot_check/hpack.py`, `http2.py`, `firstflight.py` | HPACK decoding, HTTP/2 frames, fields of the first flight |
| `parrot_check/responder.py` | scripted TLS and HTTP/2 server that records what a client sends, record by record |
| `parrot_check/collect.py`, `report.py` | Chrome bench: sampling and tables |
| `parrot_check/minecraft.py`, `mcscan.py` | Minecraft bench: probes, runs and tables |
| `data/` | samples of the checked-in run |
| `results/` | tables computed from `data/` |

The HPACK tables in `parrot_check/hpack_tables.tsv` were generated from the text of RFC 7541, and the HPACK
tests use the examples of its Appendix C.

## License

MIT, see `LICENSE`.
