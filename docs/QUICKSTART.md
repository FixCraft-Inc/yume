<!-- Generated from docs/src/en_US/pages/quickstart.doc by scripts/yume_docs.py. Edit that file, not this one. -->
# YUME quick start

This builds YUME, creates a server and a client on one Linux machine, and
connects them through a local SOCKS5 listener. To skip the build, [install the
Debian 13 packages](PACKAGING.md#install-on-debian-13) or the
[Linux release files](release/LINUX-QUICKSTART.md) and leave out `build/bin/`
in the commands below.
[YUME explained](EXPLAINED.md) shows how the pieces fit together, and the
[glossary](GLOSSARY.md) defines the terms.

## Build

```bash
git clone https://github.com/FixCraft-Inc/yume.git
cd yume
./ezbuild.sh --tests
```

`ezbuild.sh` first fast-forwards a checkout without local changes to its upstream branch and
installs missing system packages with `sudo apt-get`. Pass `--no-pull` or set
`YUME_SKIP_DEPS=1` to skip either. `YUME_SKIP_DEPS=1` also stops it from
building the pinned OpenSSL or a libnghttp2 fallback, so it works only when an
earlier build has cached the pinned OpenSSL and libnghttp2 1.64 or later is
installed or cached. The normal build produces `build/bin/yume`, `build/bin/yumed`,
`build/bin/yume-setup` and `build/bin/yume-doctor`. It prepares
the pinned, patched OpenSSL required by the native TLS profile and uses a
bounded build job count. It does not prepare or change the separate BaseFWX
checkout. Native Linux applications also need libsystemd development files;
see [build requirements](../CONTRIBUTING.md#build).

Use an isolated build directory for a sanitizer or shared SDK build.

## Create a local kit

`yume-setup` makes the kit with the same OpenSSL release as `yume`, and
`yume-doctor` checks it:

```bash
build/bin/yume-setup init \
  --host localhost --port 8443 \
  --output "$PWD/yume-kit" --client-name laptop
build/bin/yume-doctor --config yume-kit/server/yumed.json
build/bin/yume-doctor --config yume-kit/client/yume.json
```

The output directory must not exist. Setup atomically publishes owner-only
credentials, a separate access PSK for the client identity, TLS material,
server and client configurations, and a static cover site. Admission, access,
TLS and composite identity credentials have distinct purposes. Do not replace
them with one shared key or expose them in logs or source control.

To move the client directory to another device, seal it into one file and
import it there with the code the seal prints:

```bash
build/bin/yume --seal-kit yume-kit/client --output laptop.kit
# on the other device, type the code when asked
mkdir -p ~/.config/yume/kits
yume --import-kit laptop.kit --into ~/.config/yume/kits/laptop
```

The destination must be a new directory, and its parent must exist. Use the GUI-managed
`$XDG_CONFIG_HOME/yume/kits/<name>` location if the imported kit should appear
in `yume-gui`.

Send the code by another channel than the file. The sealed file has no
readable header and holds the client's private key, access PSK and admission
key, so treat it like the directory.

The local kit uses a one-off CA named after the host and sample cover content.
For a public endpoint, choose the cover content and
[a certificate its visitors trust](OPERATIONS.md#public-endpoints).
Use a DNS name for `endpoint.host`. A fixed dial address belongs in the client's
`endpoint.connect_address`; hostname and admission checks still use `host`.

## Start both processes

Validate the daemon configuration, then run it in one terminal:

```bash
build/bin/yumed --config yume-kit/server/yumed.json --validate
build/bin/yumed --config yume-kit/server/yumed.json
```

In another terminal:

```bash
build/bin/yume --config yume-kit/client/yume.json --validate
build/bin/yume --config yume-kit/client/yume.json
```

The daemon serves ordinary HTTPS cover and authenticated tunnel traffic on
its configured listener. The generated kit needs no separate Node process.
Port 8443 needs no privileged bind capability. A managed service on port 443
can grant only `CAP_NET_BIND_SERVICE`; see [packaging](PACKAGING.md).

The client exposes SOCKS5 on `127.0.0.1:1080`. For example:

```bash
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

CONNECT resolves destination names on the daemon. Every resolved address must
satisfy the service's destination policy. The kit permits public destinations;
private or loopback destinations need an explicit network in the corresponding
server adapter. UDP ASSOCIATE uses the configured packet service and preserves
individual datagrams. Local SOCKS connections are refused while no YTP session
is active. The client reconnects with bounded backoff after session loss.
Stop either process with SIGINT or SIGTERM.

## Validate and extend

```bash
ctest --test-dir build --output-on-failure
build/bin/yume --version
build/bin/yumed --version
```

For other hosts, provision a kit for the endpoint's DNS name and move each
client bundle through an authenticated channel. Run doctor and `--validate`
as the identity that will run the program. Security policy has no command-line
overrides. The client's run settings, listed in `yume --help`, change only the
address it dials, its SOCKS5 listener and its control socket path.

[The native development guide](development/ytp1/README.md) owns detailed
credential, managed Linux TUN, packet policy, reconnect and embedding guidance.
[ABI.md](ABI.md) describes the experimental SDK, which the Android client
uses. `yume --seal-kit` turns a client directory into the one file and code
that client imports. This quick start connects directly to an explicitly
configured server. TCP circuits through two or three servers of one operator's
cluster are also implemented, with their own setup and consent rules in
[cluster 1](protocol/CLUSTER_1.md). Decentralized discovery remains planned.
