<!-- Generated from docs/src/en_US/pages/threat_model.doc by scripts/yume_docs.py. Edit that file, not this one. -->
# YUME 0.3 threat model

This page states what YUME protects, from whom, and what each party can still
see. [Implementation status](IMPLEMENTATION_STATUS.md) records which parts are
tested and where.

## Assets and actors

| Actor | Visibility or capability |
| --- | --- |
| Path observer | TLS metadata plus encrypted size, timing, direction, and volume |
| Active prober | Opens arbitrary TLS/HTTP requests and repeats captured admission attempts |
| Website visitor | Receives the cover site, static files that `yumed` loads at start and serves from its own process |
| YUME server operator | Terminates TLS/YTP, holds server credentials, authenticates client identities, and sees direct destinations and unprotected application bytes |
| Client host | Holds one client identity and access PSK and sees local application plaintext |
| Application peer | Receives an authenticated YUME identity and named service, not proof that either endpoint is uncompromised |
| Destination | Sees the chosen route provider's egress address and application traffic |

YUME protects traffic between a client and its terminating endpoint.
Application encryption, such as HTTPS, keeps content private from that
endpoint. Host security and traffic-analysis resistance have the boundaries
described below.

<!-- yume-diagram: trust_boundary -->
<img src="diagrams/trust_boundary-vertical.svg" alt="Where application encryption ends" width="388" height="480">

<details>
<summary>What each part does</summary>

- **Application HTTPS**: The application authenticates and encrypts to its own destination independently of YUME. ([`docs/THREAT_MODEL.md`](THREAT_MODEL.md))
- **yume or libyume**: Seals the application's bytes into YTP records inside TLS to yumed. It does not replace the application's TLS. ([`src/engine/session_engine.cpp`](../src/engine/session_engine.cpp), [`src/providers/tls13_secure_channel.cpp`](../src/providers/tls13_secure_channel.cpp))
- **yumed**: Reads identities and destinations and removes YUME protection. HTTPS content remains encrypted, while plain application content is readable. ([`src/providers/direct_route_handler.cpp`](../src/providers/direct_route_handler.cpp), [`src/runtime/native_egress_policy.cpp`](../src/runtime/native_egress_policy.cpp))
- **Origin**: Terminates HTTPS and decrypts the request. It sees the exit server's address. ([`docs/THREAT_MODEL.md`](THREAT_MODEL.md))
- **Path observer**: Observes the client-to-server connection. TLS hides payloads, but ClientHello, site name, endpoint IP and traffic geometry remain visible. ([`docs/STEALTH.md`](STEALTH.md))

</details>

<details>
<summary>Text version</summary>

```text
+--------------------+
|  Application HTTPS |
|  TLS to origin     |
+----------+---------+
           |
           v HTTPS bytes
+----------+---------+            +--------------------+
|  yume or libyume   +----------->|  Path observer     |
|  YTP/1 over TLS    |  metadata  |  IP, sizes, timing |
+----------+---------+            +--------------------+
           |
           v ==YUME==> YTP inside TLS
+----------+---------+
|  yumed             |
|  YUME ends here    |
+----------+---------+
           |
           v same HTTPS bytes
+----------+---------+
|  Origin            |
|  HTTPS ends here   |
+--------------------+
```

</details>
<!-- /yume-diagram -->

With a circuit, the entry authenticates the client, the middle knows its
neighbours and the exit opens the destination. All nodes belong to one
operator, who can combine their observations. Circuit layers do not hide
timing or protect unencrypted application content from the exit. See
[circuit 1](protocol/CIRCUIT_1.md).

## Credential boundary

Each authorized client identity has:

- a composite Ed25519 + ML-DSA-87 signing identity;
- a unique 32-byte access PSK;
- the server's trusted composite public identity;
- server TLS trust material;
- server ML-KEM material;
- the server's shared 32-byte front-door admission key.

Server setup stores client identity, access PSK, and authorization together.
Each client has a separate access PSK so theft of one PSK does not expose a
secret shared by every client. Private credentials are referenced by strict
config paths, created and read with owner-only permissions, and never embedded
inline or printed by setup/doctor. Removing a client and reloading ends its
session authority, but its issued kit retains that admission key and can
still reach YTP authentication through the front door. Admission does not
grant a session or replace the client's identity and access PSK.

Endpoint compromise can expose plaintext, long-term credentials, and live
session state. File permissions and best-effort wiping cannot defend against a
process that is already compromised, swap/core copies, malicious endpoints, or
credentials copied before installation.

System DNS and NSS parsing runs in a separate resolver helper process, outside
the parent's memory and without inherited credential descriptors. On Linux
the helper verifies empty capability sets and no-new-privileges before it
serves. It keeps the parent's user identity, so a compromised helper can still
read that user's credential files and may access other same-user processes
where the operating system permits. This is process-memory separation, not a
separate-user or filesystem sandbox.

## Public admission and cover

Admission must be cheap, bounded, keyed, and replay protected before expensive
YTP authentication work. Missing, malformed, replayed, wrong-key,
exporter-mismatched, or authority-mismatched input stays on the configured
cover's genuine website behavior. It must not expose an AUTH parser, YUME error, retry
hint, or protocol downgrade to an unauthenticated peer.

The current admission proof carries neither a wall-clock expiry nor a
profile ID. Its nonce reservation expires by monotonic time, and its TLS
exporter prevents reuse on another connection. Saturated replay or promotion
capacity also stays on the cover path.

`yumed` serves the cover site itself, in the process that holds the server's
keys. The site is static files read once at start, so a request selects a
preloaded page, reaches no other program and opens no file. No separate process
stands between the web front and the keys. A fault in the code that parses TLS,
HTTP/2 or the admission request is therefore a fault in the key-holding
process. Reverse-proxy cover is not available, and `yumed` refuses to start
with it configured.

This limits protocol fingerprint and asymmetric-work exposure; it cannot
prevent link saturation, kernel-state exhaustion, or all TLS handshake denial
of service.

## Cryptography

YTP/1 uses one fixed set of algorithms, the suite in
[YTP/1](protocol/YTP_1.md#fixed-security-composition), and every session uses
all of them. Nothing is negotiated, so an attacker on the path cannot steer a
session to a weaker or classical-only mode. A stripped component, changed
transcript, exporter mismatch, replay, role confusion, invalid capability list
or provider mismatch ends the session.

| Job | Algorithms | Hard problem it relies on |
| --- | --- | --- |
| Prove each peer's identity | Ed25519 **and** ML-DSA-87. Both signatures must verify. | Discrete logarithms on Curve25519, and the Module-LWE and Module-SIS lattice problems |
| Agree on session keys | X25519 **and** ML-KEM-1024, combined with the client's 32-byte access PSK and a secret exported from the TLS 1.3 connection | Diffie-Hellman on Curve25519, and Module-LWE |
| Derive keys | HKDF-SHA256 | SHA-256 as a pseudorandom function |
| Encrypt records | AES-256-GCM, with a new key and nonce for every record | AES-256 |

ML-KEM-1024 and ML-DSA-87 are the strongest parameter sets of NIST's
post-quantum standards, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
and [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final). NIST places both in
security category 5, its highest: breaking them must cost at least as much as
searching for an AES-256 key
([NIST's category definitions](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/evaluation-criteria/security-(evaluation-criteria))).
OpenSSL 3.5 performs every operation. YUME loads its default provider into a
private library context and has no fallback provider.

### Hybrid keys

A session's first keys come from one HKDF over all of its inputs together: the
X25519 and ML-KEM-1024 shared secrets, the access PSK, the TLS exporter, the
suite and security parameters, both roles, both identities and capability
lists, and the handshake transcript. Reading the session needs every secret
among them. An attacker who breaks X25519, for example with a future quantum
computer, still has to break ML-KEM-1024 and learn the client's PSK. A flaw
found later in ML-KEM still leaves X25519 and the PSK in place. Impersonating a
peer needs forgeries of both of its signatures.
[RFC 9954](https://www.rfc-editor.org/rfc/rfc9954) describes the same way of
combining a classical and a post-quantum key exchange for TLS 1.3.

### Recorded traffic

Traffic recorded today stays protected if a quantum computer later breaks
X25519. Each direction of a session replaces its keys at least every 1 MiB,
512 records or 500 ms of sending by default (see [keys](EXPLAINED.md#keys)).
Each replacement runs a new X25519 and ML-KEM-1024 exchange with key pairs made
for it alone, mixes the result into the previous root, and erases the old root
once the peer uses the new one.

- A session's first keys depend on the server's long-term ML-KEM-1024 key and
  the client's PSK. Someone who later steals both, and can break X25519 and
  the outer TLS connection's key exchange, could read the first epoch of each
  direction.
- Every later epoch also depends on a one-time ML-KEM-1024 key pair that no
  longer exists, so stolen long-term keys do not reveal it.

These protections assume that neither endpoint is compromised while it runs
and that OpenSSL implements the algorithms correctly. Authentication proves
which server a client reached. That server still ends the tunnel and sees what
[the table above](#assets-and-actors) lists.

## Records and rekeying

Each direction has separate root and epoch state. A record token binds epoch
and monotonically increasing sequence into the YTP/1 AAD; a derived
AES-256-GCM key is used once. Replays, gaps, wrong direction/epoch, metadata
mutation, data after close, and counter exhaustion fail closed.

Rekey work and prepared epochs are bounded. New hybrid contributions feed
directional state, old and temporary secret material uses wipeable RAII storage,
and cancellation destroys pending work. Races must not admit a record under an
unconfirmed or reused key.

After a key leaks, later epochs recover once a fresh exchange happens that the
attacker did not see, provided the old secrets were erased and the attacker no
longer controls an endpoint. Rekeying cannot protect plaintext or keys that a
compromised endpoint already holds.

## Authorization and egress

Authenticated capabilities are availability statements, not permissions.
Every OPEN is checked against authenticated identity, exact service and kind,
strict destination encoding, per-service policy, and current resource limits.
Sharing a name across stream and packet kinds does not merge their policies;
the `(name, kind)` pair remains the authorization key.

Only the dispatcher can construct an authorized route request. Direct TCP/UDP
providers cannot bypass identity or destination policy. DNS resolution and
socket creation must apply the same policy to every resolved address, prevent
time-of-check/time-of-use policy changes, and invoke any embedding socket
protection callback before connect/send.

The terminating server sees direct destinations and any content not protected
by an independent application protocol. A route through another network changes
who sees the exit but does not hide the request from the YUME server.

## Resource containment

Before allocation or asynchronous scheduling, enforce bounds on frame and AUTH
size, fields, service names, stream IDs/count, pending opens, per-stream and
connection credit, queued bytes, control messages, packet size/batch, admission
replay state, handshake work, and rekey work.

The native engine and providers own admission, retained buffers and credit.
Receive-credit tokens return credit on destruction and contain callback
exceptions. The carrier and TCP providers use reserved control dispatch for
close, cancellation and credit return. Their caller closes owners, finishes
the execution context and drains accepted completions. Terminal session
failure clears deferred records and pending security work. Focused tests
exercise allocation failure, cancellation and callback exceptions at these
boundaries. They do not prove complete cleanup under every possible failure.

Bounds reduce supported-process blast radius. They do not guarantee
availability against an attacker controlling the link or external OS/resource
limits.

## Traffic-profile boundary

A qualified profile pins observable TLS/H2 semantics and cover behavior to
immutable captures and a named environment. Application traffic still exposes
encrypted timing, direction, size, concurrency, and volume. Traffic geometry
is not constant-rate padding and no universal classifier result transfers to a
different browser, server, network, or application mix.

Claims name the exact profile, observer and evidence environment. Measured
resistance applies to those conditions.

## Scope

YTP/1 covers direct routes, forwards, named services, modules and packet
adapters, and a client can route its TCP streams through a circuit in one
operator's cluster. Native YTP/1 has no command execution. Chat and file relay
are planned as modules on the relay channel library, each with its own design.
The desktop GUI is a separate client of the control socket. See
[implementation status](IMPLEMENTATION_STATUS.md).

## Validation

[Implementation status](IMPLEMENTATION_STATUS.md#freeze-gates) owns release
gates and remaining qualification. Security claims require evidence for the
property and environment they describe.
