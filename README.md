<!-- Generated from docs/src/en_US/pages/readme.doc by scripts/yume_docs.py. Edit that file, not this one. -->
# <div align="center"><img src="docs/assets/readme-banner.svg" alt="YUME" width="480"></div>

YUME carries TCP, UDP and IP traffic through a server you control. Its client
(`yume`) and server (`yumed`) speak YTP/1, the YUME Transport Protocol.

Yume (夢) means dream in Japanese. The dream is an internet anyone can reach.
The design puts security first, then stealth, then usable speed.
[Why YUME exists](docs/WHY_YUME.md) tells the story behind the name.

YUME `0.3.0-rc1` is a release candidate for Linux x86-64, in active
development, with an independent security review planned.

- Website: <https://yume.fixcraft.jp>, also at <https://yume.fixcraft.org>
- Source: <https://github.com/FixCraft-Inc/yume>
- Issues: <https://github.com/FixCraft-Inc/yume/issues>

## What it does

Applications reach `yume` through a local SOCKS5 listener (TCP CONNECT and UDP
ASSOCIATE), through a local port forwarded to one destination or service, or
the whole Linux machine routes through a managed TUN device.
By default, `yume` carries connections over one session to `yumed`, which
opens the destination sockets allowed by its policy. Configured TCP circuits
can instead leave through two or three servers in one operator's cluster.

The connection opens with TLS 1.3 and HTTP/2 using a captured Chrome profile.
The tunnel carries records in WebSocket frames. The front door serves ordinary
HTTP/2 requests from the cover site. A fresh admission proof opens a carrier,
where clients authenticate with composite Ed25519 and ML-DSA-87 identities.
Session keys combine
ML-KEM-1024, X25519, a pre-shared key and the TLS exporter, and application
data uses one-use AES-256-GCM record keys. ML-KEM-1024 and ML-DSA-87 are in
NIST's highest security category, and recorded traffic stays protected if a
quantum computer later breaks X25519
([threat model](docs/THREAT_MODEL.md#cryptography)).

In a direct session, `yumed` ends the tunnel, so it knows which client connected
and where its traffic goes. HTTPS inside the tunnel keeps page content between
the application and the site. [Implementation status](docs/IMPLEMENTATION_STATUS.md)
lists what each part is tested with.

## Install

On Debian 13, [add the package repository](docs/PACKAGING.md#install-on-debian-13),
then install the client or the server:

```bash
sudo apt install --no-install-recommends yume   # client, yume-setup and yume-doctor
sudo apt install yume-daemon                    # server
```

Without that option `yume` also brings in the server package, whose service
stays disabled.

On Ubuntu 24.04 and other systems with glibc 2.38 or newer, use the signed files from
[GitHub Releases](https://github.com/FixCraft-Inc/yume/releases) with the
[Linux quick start](docs/release/LINUX-QUICKSTART.md).

## Build

```bash
git clone https://github.com/FixCraft-Inc/yume.git
cd yume
./ezbuild.sh
```

This builds `build/bin/yume` and `build/bin/yumed` with the pinned, patched
OpenSSL. You can build and run both programs and the optional `libyume` without
BaseFWX. See [the contributor guide](CONTRIBUTING.md) for direct CMake builds.

`ezbuild.sh` installs build dependencies with the system package manager
through `sudo`, such as `sudo apt-get` on Debian and Ubuntu. It caches
downloads, the patched OpenSSL build and build locks in `~/.cache/yume`, or
in `YUME_CACHE_ROOT` when that is set.

`YUME_SKIP_DEPS=1` skips the package step and also stops `ezbuild.sh` from
building the pinned OpenSSL or a libnghttp2 fallback. Use it only when the
packages are already installed, an earlier build has left the pinned OpenSSL
for the current patch series in the cache, and libnghttp2 1.64 or later is
installed or cached.

## Set up a tunnel

`yume-setup` writes a server and client kit: configuration, credentials and a
cover site.

```bash
sudo cmake --install build
yume-setup init \
  --output ~/yume-kit \
  --host yume.example.com \
  --port 443 \
  --client-name laptop
```

The [quick start](docs/QUICKSTART.md) continues from here. The kit contains
private keys, so move client files over a trusted channel.

## Programs

| Program | Purpose |
| --- | --- |
| `yume` | Client: SOCKS5 TCP/UDP listener, local forwards and Linux managed TUN |
| `yumed` | Server: TLS/HTTP/2 front door, cover site, authentication, policy and exit |
| `yume-setup` | Creates server and client kits, adds and removes clients |
| `yume-doctor` | Checks configuration and credential files |
| `libyume` | Optional C library for embedding the client or server in another program |
| `yume-gui` | Optional desktop window that imports kits and starts, stops and shows clients |

The [desktop GUI](docs/GUI.md) builds with Qt 6 when enabled and talks to each
client only through its control socket. Server [modules](docs/MODULES.md)
receive authorized streams over private UNIX sockets. Chat and file-transfer
libraries are available for future modules.

## Documentation

For the full list of guides, see the [documentation map](docs/README.md).

- [YUME explained](docs/EXPLAINED.md) for how a connection works and what
  each party can see
- [quick start](docs/QUICKSTART.md) and [operations](docs/OPERATIONS.md) to run
  a server and clients
- [threat model](docs/THREAT_MODEL.md) and [stealth](docs/STEALTH.md) for the
  security claims and their limits
- [architecture](docs/ARCHITECTURE.md), [C ABI](docs/ABI.md) and
  [YTP/1](docs/protocol/YTP_1.md) to embed or change YUME

## License

YUME is licensed under the GNU Affero General Public License, version 3 or
later. See [LICENSE](LICENSE).
