<!-- Generated from docs/src/en_US/pages/why_yume.doc by scripts/yume_docs.py. Edit that file, not this one. -->
# Why YUME exists

YUME exists to help people reach the internet freely through servers they
control. Its transport carries TCP, UDP and IP packets over one authenticated,
browser-shaped connection. You can run it as a client and server or embed the
same engine in another program.

Yume (夢) means dream in Japanese. Anime openings helped inspire the name,
and the dream is an internet anyone can reach. The name also suggests an
illusion. To a deep packet inspection system looking for tunnels, a YUME
connection aims to look like an ordinary visit to a website.

When goals conflict, YUME picks security first, then stealth, then speed. It
still has to be fast enough for everyday use, including HD video.

Its protocol, YTP/1, and its implementation are written for this project.
Other transports are useful for comparison, but they do not set YUME's design
or feature list.

## What a client gets

A client reaches the server through SOCKS5, local forwards, a managed Linux TUN device, or the
[C ABI](ABI.md) for named byte streams, packets and routed TCP/UDP. Each uses
the same native transport. The server checks each client's identity and
destination policy before opening a destination. Operators grant services and set
per-client limits as described in [operations](OPERATIONS.md#client-identities-and-limits).

## Security contract

YTP/1 has one fixed cryptographic composition and no weaker mode. Each peer
proves its identity with both Ed25519 and ML-DSA-87 signatures, and session
keys combine X25519, ML-KEM-1024, a per-client pre-shared key and the TLS 1.3
exporter. Records use one-use AES-256-GCM keys, and each direction replaces its
keys through fresh X25519 and ML-KEM-1024 exchanges. ML-KEM-1024 and ML-DSA-87
are in NIST's highest security category, so traffic recorded today stays
protected if a quantum computer later breaks X25519. The
[threat model](THREAT_MODEL.md#cryptography) states what an attacker has to
break and the assumptions behind it.

## Cover website

`yumed` serves ordinary HTTP/2 requests from a configured static website.
A valid, replay-protected admission proof opens a carrier for YTP/1
authentication. The browser-shaped TLS and HTTP/2 geometry is a separately
versioned profile, so recapturing a newer browser does not change YTP/1.

The profile comes from real browser captures, and tests compare YUME's
ClientHello and HTTP/2 opening with them. [Stealth](STEALTH.md) describes the captures and what
they measured.

## Pinned dependencies

Source dependencies are pinned and listed in a deterministic SPDX 2.3 SBOM,
[`docs/release/SBOM.spdx.json`](release/SBOM.spdx.json):

```bash
SOURCE_DATE_EPOCH=0 python3 scripts/check_dependency_sbom.py --check
```

A release must also publish binary hashes, the toolchain, the linked-library
inventory and a signed manifest.
