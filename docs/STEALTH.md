<!-- Generated from docs/src/en_US/pages/stealth.doc by scripts/yume_docs.py. Edit that file, not this one. -->
# YUME stealth transport

YUME keeps its admitted tunnel inside a TLS 1.3, HTTP/2 and WebSocket
connection that follows a captured Chrome session: its ClientHello, request
headers, HTTP/2 settings and asset order. The same public listener serves
ordinary HTTP/2 requests from a static cover site that `yumed` loads at start.
Admission and YTP/1 authentication run before any application traffic is accepted.

This page describes that profile, the carrier, admission and cover, and the
captures behind them. Connection timing and volume follow the application.
[What observers can still see](#what-observers-can-still-see) and the
[classifier gate](#classifier-gate) cover that side.

## One captured profile

The active client and cover identity comes from the immutable registry in
`config/transport_profiles.json` and `src/stealth/cover_profile.*`. The
registry selects a committed browser and cover-server fixture under
`tests/fixtures/`. It owns the TLS choice, request headers, HTTP/2 settings and
priorities, asset order, WebSocket behavior, and cover-server identity.

Tests compare production consumers with that fixture. A new browser or server
identity needs a new capture, registry entry, wire tests, and end-to-end
evidence. Changing only a User-Agent string or rotating profiles per connection
is not supported.

Recent nghttp2 versions no longer emit the legacy priority bytes captured from
the target browser. YUME's narrow wire-profile adapter inserts or verifies those
captured bytes while nghttp2 continues to own HPACK, stream state, flow control,
and the rest of the framing.

## Carrier lifecycle

The connection remains valid HTTP/2 for its full lifetime:

1. The client loads the captured cover page and assets.
2. It opens an RFC 8441 extended `CONNECT` stream with
   `:protocol = websocket`.
3. Encrypted YUME records travel as WebSocket binary messages inside HTTP/2
   DATA frames.
4. HTTP/2 and WebSocket control frames close the session without switching to a
   proprietary outer syntax, in the order the captured session used (below).

Client WebSocket frames are masked and server frames are not. SETTINGS, ACK,
WINDOW_UPDATE, fragmentation, PING/PONG, CLOSE, RST_STREAM, GOAWAY, partial
writes, and backpressure have explicit handling and bounded state.
An empty WebSocket CLOSE payload is valid. A nonempty one must contain a code
in 1000-1003, 1007-1014 or 3000-4999 and a strict UTF-8 reason. Both roles
reject malformed CLOSE payloads before accepting or echoing them. The encoder
enforces the same code and reason rules.

Both roles use manual receive credit for the admitted carrier. Control and
cover bytes are credited when parsed. Tunnel bytes retain their matching credit
until the destination or local sink consumes them. This preserves bounded
backpressure without changing the captured opening SETTINGS. Once admitted,
each side's receive window is twice its session byte budget, at least 8 MiB
and at most 128 MiB, so the carrier does not limit a session before YTP credit
does. The default budget keeps 8 MiB. A larger window changes WINDOW_UPDATE
timing and burst geometry, which has no capture or classifier evidence yet.
`limits.credit_returns_per_window` above 2 adds small YTP credit records
upstream during downloads, which also has no capture evidence.

Idle carriers do not invent periodic traffic. Any active PING, close sequence,
padding, or future cadence must come from a committed target capture.

When `yume` stops, its carrier closes the way the captured Chrome session
closed its WebSocket after the 42-second hold:

1. If the client has read nothing for more than ten seconds, it sends one
   HTTP/2 PING in a TLS record of its own, as Chrome does, and the server
   acknowledges it.
2. The client sends a masked WebSocket CLOSE with the captured 18-byte
   payload.
3. The server echoes the CLOSE unmasked and ends the stream, as the Node
   server did.
4. The client ends the connection once the echo arrives, or after three
   seconds without one.

Neither side sends GOAWAY. The capture records none, and Chrome sends GOAWAY
only when it closes a session on an error. The PING follows Chromium's rule of
one PING before any write to a session that has read nothing for ten seconds,
with no second PING until ten seconds after the last. The capture shows that
rule once, before the close. A write that resumes an idle session is covered by
the same rule but has no capture of its own yet. A server that closes first
still ends the connection at once, because no capture shows that case.

Once the WebSocket is open the client also fetches `/favicon.ico`, as the
captured Chrome session did on stream 9, with the headers and priority the
profile records. The cover answers it like any other request.

## Admission and failure behavior

Every client holds two independent 32-byte random secrets:

- the admission key, which the server shares with its clients, lets a request
  reach AUTH
- the client's own access PSK contributes to its session keys

Each is a file of exactly 32 raw bytes, not all zero, read through the
owner-only secret-file reader, and both are distributed out of band. The
server refuses an access PSK equal to the admission key. There is no
public-key-only or empty-secret public-node mode.

Admission is an HMAC-SHA256 token in the extended CONNECT path over the
canonical TLS SNI, an exporter from this TLS connection and a random nonce
([YTP admission](protocol/YTP_1.md#h2-admission-v1)). Wall-clock time and the
evidence profile are not part of it, and one TLS connection can promote at
most one carrier. The nonce enters a replay cache that every listener in the
process shares. It keeps each nonce for twice the 30-second connection
deadline, after which no connection can present that proof, and holds 65536
of them, about a thousand admissions a second. When full it refuses new
admissions rather than dropping live entries. A restart loses that state. TLS
SNI and HTTP/2 `:authority` must agree.

A missing, malformed, wrong-key, replayed or cache-saturated proof, or a
request beyond promotion capacity, stays in cover handling and never reaches
AUTH. GET and HEAD select static routes, including requests that use `host`
when `:authority` is absent. Other methods get the fixed 405.
Malformed requests and resource limits can end the connection.

A later PSK or transcript failure closes the admitted carrier without a
plaintext YUME marker or downgrade response.

## Cover site

`yumed` terminates public TLS and HTTP/2 and serves cover from an immutable
static site it loads from a confined directory at start. The site must hold the
assets the active browser profile loads, or startup fails. Requests select
preloaded routes, so serving cover reads no file and resolves no name.

The site's limits are fixed. A file is at most 1 MiB and the whole site at most
16 MiB. The directory holds at most 256 files and directories, nested at most
16 levels, and serves at most 256 routes, where each `index.html` counts twice
because its directory's URL serves it too. A hidden file, a symlink or a
special file anywhere in it fails startup. `yume-doctor` and
`yumed --validate` load the site the same way and name the entry they refuse.

`yumed` picks its TLS cipher the way the captured Node server does, from its
own order and not from the client's: AES-256-GCM, ChaCha20-Poly1305, then
AES-128-GCM under TLS 1.3, and Node 24's cipher string under TLS 1.2. The
ServerHello is not encrypted, and OpenSSL's default would answer Chrome with
AES-128-GCM where Node answers with AES-256-GCM. The order comes from the
registry's `cover_server_tls`. The TLS 1.3 half is checked against the
capture. No capture shows a TLS 1.2 connection, so that half copies Node's
configuration.

Tunnel payloads, client identities, admission values and session secrets never
reach cover handling. One connection may hold at most 64 open cover streams
and make 256 requests, and a response is served only while it fits under
4 MiB of queued output. One 30-second deadline covers the TLS handshake,
requests and cover drain until a carrier is promoted.

Those are availability bounds. They are not proof that overload looks exactly
like the target cover server. A reverse-proxy cover in front of a real website
can be written in schema 1 but is not implemented yet, and a server configured
with one refuses to start.

## What observers can still see

An IPv4 literal in the server `host` is sent in the TLS server name, unlike
browsers. Prefer a DNS `host` with `connect_address` (or a cluster node's
`address`) to dial a numeric address. IPv6 literal server hosts are refused.

A passive network observer can see the destination IP, ClientHello (including
SNI), TLS record sizes, timing, duration, and transferred volume. TLS 1.3
encrypts the certificate exchange, although an active peer can inspect the
certificate by connecting. A hosting provider
can also see the daemon's outbound destinations. The terminating daemon sees
authenticated client identities, requested targets, and decrypted YUME stream
bytes unless an application protocol such as HTTPS protects them end to end.

Valid HTTP/2 removes a proprietary post-handshake grammar. Keyed admission and
the cover path make simple probes less informative. Neither property provides
anonymity or prevents statistical traffic analysis.

The first matched capture of native `yume` against the captured Chrome
session ran the same workload five times per arm on one host (2026-09-28).
The close matched: one 34-byte client record after the 42-second quiet
period. So did the upload record count, the largest record size and the
single long gap. These differences remain, all visible from TLS record
sizes and timing alone:

- The session carries about 14 KB more upstream and 17 KB more downstream
  than the browser's. Most of it is YTP/1 AUTH: the server speaks first
  after the upgrade with about 9.3 KB, the client answers with about 9.3 KB
  and the server adds 4.9 KB.
- Node sends 39 to 47 small download records, mostly HTTP/2 flow control,
  where the YUME server sends 10, so YUME's download records are fewer and
  fuller. Chrome sends 12 to 15 small upload records, `yume` sends 7.
- Chrome and Node write each request and control frame in a TLS record of
  its own. YUME writes one flush as one record, except the preface PING and
  the server's WebSocket PING.
- `yume` answers the server's PING at once, before the fragmented message
  behind it. Chrome answers after the first echoes.
- `yumed` answers the ClientHello in about 0.5 ms where Node takes 1.3 to
  2 ms, and the direction changes 45 to 63 times per session against 73 to
  83.
- Without `limits.idle_epoch_rotation`, the first send after more than half
  a second of quiet starts a key rotation, an exchange of about 1.7 KB each
  way at the start of the next burst. The workload sends one burst, so the
  capture does not show this.

The established cover reference refuses HTTP/1.1-only ALPN offers. YUME
also requires `h2` and has no HTTP/1.1 site handler. Without ALPN, YUME
completes TLS, writes the same bounded 239-byte HTTP/1.0 403 refusal as the
pinned Node reference immediately after the handshake (even when the peer has
sent no request bytes), then closes without publishing a cover channel. The
refusal is a fixed write and does not parse HTTP or affect H2 admission. The
payload matches.

The end of a connection follows the reference too. The server closes with a
TLS close-notify and a FIN, except after a TLS 1.3 refusal without ALPN, where
Node sends no close-notify either. A protocol error, a wrong preface or a
client's GOAWAY gets the GOAWAY code Node uses, and the connection then closes
at once. A request answered before its body ended is reset, session tickets
have Node's length, and requests that arrive together are answered headers
first. A session's only server PING goes out right before the first fragmented
message, so a session without a message of 16 KiB or more has none.

A probe comparison with the pinned reference (2026-12-28) sent the same 85
probes to both servers. These differences remain:

- The server closes every connection that has not become a carrier after 30
  seconds, busy or not. The reference closes an unfinished TLS handshake after
  120 seconds and set no limit on an idle HTTP/2 connection in 135 seconds of
  watching.
- When a request and a protocol error arrive in one write, the reference
  answers the request and closes without a GOAWAY. `yumed` sends the GOAWAY
  and no answer.
- When a GOAWAY that names an error follows a request whose body is still
  open, `yumed` also resets that request.

Not-found pages and paths with a query depend on the site each server was
given, so they are no difference in the server.

Native H2 cover responses now include the reference's `Date` and
`cache-control: public, max-age=60` headers, with the static site's content
headers kept in the reference order. At the static-site boundary, methods other
than GET and HEAD receive the reference's fixed 405 response: `text/plain;
charset=utf-8`, `cache-control: public, max-age=60`, `content-length: 19`, and
`Method Not Allowed\n`. Method rejection precedes target lookup. GET and HEAD
retain the configured routes and not-found representation. Authenticated H2
WebSocket admission is decided before static-site handling.

Diagnostic TLS probes do not qualify Chrome parity or a classifier gate.
The `0.3.0-rc1` candidate [fails the classifier gate](#classifier-gate).

## Circuit sessions

The circuit capture (`scripts/yume_circuit_capture.py`, 2026-09-29) runs the
same workload five times through three-hop circuits of four clustered nodes
on one host, with no added delay, and describes the client's session against
the browser sessions above. It is a baseline for later changes, not a
verdict. Sixteen of the nineteen gate features do not overlap the browser's
range:

- The session carries more records than the browser: 130 to 134 up and 159
  to 184 down, against 105 and 142 to 145. They average 8.7 to 9.0 KB up and
  9.2 to 10.0 KB down, against 10 KB and 7.3 to 7.4 KB.
- A full cell and its framing fill one 16401-byte record, the largest TLS
  sends, as the browser's bulk records do ([circuit 1](protocol/CIRCUIT_1.md),
  Cells). The first capture, with 16384-byte cells, sent every full cell as
  that record and one of about 100 bytes, on the client's session and every
  link, and carried 196 to 208 records up and 256 to 298 down.
- Partial reads at the exit are padded to their bucket, so the download
  carries 1.47 to 1.79 MB for 1 MiB of echo, where the upload carries 1.17
  MB.
- The direction changes 115 to 121 times against 75 to 77, and the session
  sends 6 small upload records and 8 small download records, against 12 to
  15 and 42 to 46.

Links between nodes carry the same cell pattern at the same sizes. One
client's traffic cannot say what links look like with many clients.

Circuit capture gives each packet reader ten seconds after SIGINT, then
kills and reaps it within five seconds. A missed deadline fails the capture.
Cleanup still attempts every child, log and namespace holder when another
cleanup fails. Relay startup rolls back its listeners and socket paths if a
later bind or thread start fails.
An idle UNIX descriptor handoff expires after five seconds, and a refused
connection worker closes that connection while the listener stays available.

## Native TLS evidence

YUME keeps two separate native TLS contracts:

- the diagnostic backend is the stock-library negative control
- the normal backend enables the default-off capability in YUME's pinned
  OpenSSL source

The normal backend passes the pinned ClientHello structure rows for the active
fixture. The diagnostic backend must remain unchanged when linked to the same
patched library. This proves the intended capability is opt-in and does not
alter unrelated TLS contexts.

The structure gate covers the fields recorded by the fixture. It does not
qualify certificate validation, exporter behavior, hello retry, resumption,
reconnect, full-session timing, build reproducibility, or classifier parity.
A matching ALPN, JA3, or JA4 value is narrower still.

The Go helper backend that transport v2 compared against has been removed.
The native backend's full handshake, resumption, soak, same-session and
classifier gates remain open in the
[implementation status](IMPLEMENTATION_STATUS.md).

## Reproducible checks

Compare the production HTTP/2 opening with the committed fixture:

```bash
python3 scripts/yume_h2_fingerprint.py chrome \
  --check chrome \
  --emitter build/bin/yume_h2_opening_probe
```

Observe one real YTP/1 session with nDPI inside a rootless network namespace:

```bash
python3 scripts/yume_ndpi_smoke.py \
  --yumed build/bin/yumed --yume build/bin/yume \
  --ndpi-reader /path/to/ndpiReader --openssl /path/to/openssl \
  --output yume-ndpi-smoke
```

The script runs the session under `unshare -rn`, so it needs no host
privileges, and writes the raw reader output and a summary to a new directory.
It observes one loopback session and is not a classifier result. Packet
capture outside such a namespace should run only on a dedicated capture host
with deliberately granted capture access. Do not give the YUME binaries root
or capture privileges to make a check pass.

The TLS first-flight relay applies its idle timeout to forwarding writes as
well as reads. The nDPI smoke runner reaps children after partial startup,
refuses failed or timed-out readers, and requires complete nonnegative packet
accounting with traffic present before reporting capture success.

The Chrome capture driver allows 15 seconds for DevTools readiness, with
one second per HTTP request, and 180 seconds for navigation and the requested
idle hold. Chrome and the TLS relay each have 15 seconds to exit normally.
An unsuccessful Chrome exit reports its status separately from a timeout.
On failure, cleanup gives each direct child five seconds after SIGTERM and
two seconds after SIGKILL. A missed deadline fails the capture and preserves
its evidence directory for inspection.

The classifier-evidence validator accepts bounded, checksummed, sanitized
artifacts and requires matched normal-browser and YUME arms. Raw NetLogs,
packet captures, credentials, and keys remain outside Git.

## Classifier gate

Freeze the target profile, workload, feature extraction, overhead budget, and
acceptance threshold before evaluating a candidate. Split data by complete
session and hold out capture day, host, network, and provider. A packet-random
split leaks session identity into both sets.

The capture relay records, for each TLS record in each direction, its
arrival time, content type and length, and never its bytes.
`scripts/yume_classifier_features.py` turns those timelines into per-session
features (record counts, sizes and their shares, gaps and direction changes)
in the document `scripts/yume_classifier_gate.py` scores under
`config/classifier_gate_v1.json`. One capture campaign is one group, and the
gate needs at least four groups and 40 sessions per arm, so a single campaign
reports INSUFFICIENT. Its `--describe` output lists each feature's range per
arm, which shows where to look but is not a classifier result.

The `0.3.0-rc1` candidate fails this gate. Captures on four days (2026-12-29
to 2027-01-01) gave 40 browser and 40 YUME sessions of the same workload, on
one host over loopback. Each day was scored by classifiers trained on the
other three. Both classifiers told every YUME session from every browser
session: ROC-AUC 1.00, where the limit is 0.60, and every YUME session found
at false-positive rates of 1 % and 0.1 %. Eleven of the nineteen features do
not overlap between the two arms. The
[remaining differences](#what-observers-can-still-see) name their causes. An
observer who records TLS record sizes and times and has samples of both can
therefore recognize this workload. The result does not measure other
workloads, real networks or how often ordinary traffic would be mistaken for
YUME. The limit stays as it is.

Report sample counts, confidence intervals, ROC-AUC, PR-AUC, and true-positive
rate at low false-positive rates across more than one classifier family. Include
active probes and simple metadata-only baselines. A finite campaign can bound
measured advantage against one named cover distribution. It cannot prove that
future DPI cannot learn YUME.

Do not add random padding, a fixed keepalive, or host-specific jitter because it
sounds browser-like. Add a bounded, versioned traffic-shape policy only when a
captured workload and held-out comparison show that it reduces
distinguishability within the release overhead budget.

## Claim language

YUME uses hybrid post-quantum key establishment. “Quantum-proof,”
“uncrackable,” “identical to Chrome,” “DPI-proof,” and guaranteed
future-proof are not supported claims. The supported post-quantum claim is the
one in the [threat model](THREAT_MODEL.md#recorded-traffic): recorded traffic
stays protected if X25519 falls, as long as ML-KEM-1024 holds and the
endpoints were not compromised.

Compromise claims must name the exposed material. A one-use message key, the
current chain or root, a prepared future root, the deployment PSK, and live
process memory have different consequences. Recovery requires fresh
uncompromised contributions. It is not correct to say that every key becomes
useless after a fixed number of milliseconds.

The [relay channel contract](protocol/RELAY_CHANNEL.md) records the relay
module's handshake and ratchet formulas. The
[YTP/1 kernel contract](protocol/YTP_1.md) records YTP/1's canonical
encodings, fixed security constants, and exact unfinished cryptographic/runtime
boundary. The [implementation status](IMPLEMENTATION_STATUS.md) records the
current release and evidence boundary.
