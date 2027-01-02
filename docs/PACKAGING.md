<!-- Generated from docs/src/en_US/pages/packaging.doc by scripts/yume_docs.py. Edit that file, not this one. -->
# YUME packaging

## Install on Debian 13

`deb.fixcraft.jp` serves the signed packages for Debian 13 on amd64. Add its
key and source once:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/fixcraft.asc \
  https://deb.fixcraft.jp/fixcraft-archive-keyring.asc
gpg --show-keys /etc/apt/keyrings/fixcraft.asc
sudo tee /etc/apt/sources.list.d/fixcraft.sources >/dev/null <<'SRC'
Types: deb
URIs: https://deb.fixcraft.jp
Suites: trixie
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/fixcraft.asc
SRC
sudo apt update
```

`gpg` must print the fingerprint
`9ED1BD5BB66D39F95D92158D259B3D6B4089FD83`. This key signs the package list.
The [release key](OPERATIONS.md#release-verification) signs the files on GitHub.

If `deb.fixcraft.jp` is out of reach, use `deb.fixcraft.org` in both places. It
serves the same files with the same signatures.

Then install the client with `sudo apt install --no-install-recommends yume` or
the server with `sudo apt install yume-daemon`, and follow its `README.Debian`
under `/usr/share/doc/`. Without that option `yume` also brings in the server
package, whose service stays disabled.

## Current install contract

The default CMake graph builds and installs the native application candidate:

- `yume` and `yumed`;
- the schema-1 `yume-setup` provisioner and `yume-doctor` validator;
- native executable manuals, configuration examples and documentation.

These programs compose YTP/1 directly and remain experimental. Setup and
doctor are native programs on the same OpenSSL release as `yume` and `yumed`,
so a kit is made and checked with no interpreter or `openssl` command.

The optional Linux desktop GUI exists and builds with `YUME_BUILD_GUI=ON`.
It is not included in the release archive or Debian packages.

After activating the pinned patched OpenSSL described in
[CONTRIBUTING.md](../CONTRIBUTING.md), a native development install is:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release \
  -DYUME_BUILD_TESTING=ON \
  -DYUME_WARNINGS_AS_ERRORS=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
cmake --install build --prefix "$PWD/install"
```

`YUME_BUILD_SHARED_ABI=ON` builds the unversioned ABI candidate. Adding
`YUME_INSTALL_EXPERIMENTAL_SDK=ON` installs its library, C header, CMake
package and pkg-config metadata for development. The SDK remains
experimental and is not a frozen runtime package.

The ABI tests compile the public header as strict C, exercise the C++
contract, validate exported symbols, parse configuration and run native
schema-1 named streams against provisioned peers. The native ABI also
supports named packet channels and routed TCP/UDP OPEN. Clean-prefix CMake and pkg-config
fixtures run when SDK installation and tests are enabled.

## Debian packages and service

The Debian source metadata selects the native application and leaves out the
shared ABI, the experimental SDK and the BaseFWX modules. It declares
two packages:

- `yume`: the native client, schema-1 setup and doctor, manuals and examples;
- `yume-daemon`: the native server, schema-1 bootstrap configuration, locked
  service account and hardened systemd unit.

The service is neither enabled nor started on installation. The bootstrap
ships no credentials. Package configuration creates the locked `yume` account
before creating its state, log and runtime directories. Operators must install
a provisioned server kit, review endpoint and destination policy, and validate
it as the service account before starting it. The unit checks required paths
and runs native configuration validation before startup. `systemctl reload yumed` validates
again and then sends SIGHUP, which reloads the credential stores without
dropping other clients. The server serves its cover site in-process.
See the package's `README.Debian` for paths and permissions.

Upgrading restarts a running daemon and leaves a stopped daemon stopped.
Removal stops the daemon and loaded module socket/service instances through
Debian's service-policy helper. Removal preserves `/etc/yume/yumed.json`;
purge removes that conffile but retains operator-installed credentials and
the service account.

Debian builds use system libraries except for OpenSSL and download nothing.
Both packages embed the pinned, patched OpenSSL, and the system's OpenSSL stays
as Debian ships it. The source package carries the OpenSSL release archive as
its `openssl` component, which `scripts/make_debian_orig.sh --openssl` writes.
The build checks the archive's pinned checksum, applies YUME's patch and uses
Debian's hardening flags.

Debian's own OpenSSL updates do not reach the embedded copy. When an OpenSSL
release fixes code that YUME uses, publish new YUME packages with a raised pin.
The packages return to the system library once Debian ships an OpenSSL whose own
API replaces the patch.

Each publication candidate needs distribution-specific build, install, upgrade
and running-service checks. Metadata, configure probes and archive tests cover
separate boundaries.

No `libyume1` or `libyume-dev` release package is emitted before ABI freeze
and release qualification. Their eventual split will separate the frozen
runtime library from the C header, discovery metadata and contract
documentation.

The Debian source archive leaves out local workspace and build files.
`scripts/check_source_archive_listing.py` holds the list of excluded paths,
and the archive builder checks its finished file listing against that list
before publishing it.

## Linux release archive

The Linux archive contains the native client, the native schema-1 setup and
doctor programs, licensing documents, quick start and manifest. The native
daemon is a separate artifact. The package writer and validator require
YTP/1/schema-1 identity, check the ELF linkage of every program and file
hashes, and reject unexpected or
duplicate archive entries.

The manifest's `build` section publishes how the programs were made: the
operating system, compiler, linker and CMake of the build, the Boost and
nlohmann_json header versions, and for each program the libraries it embeds,
the libraries it loads and the oldest glibc and C++ runtime versions it
accepts. The packager reads this from the CMake build directory and the
finished programs. The preflight reads the programs again and refuses a
difference, an undeclared library or an OpenSSL other than the pinned one.
See the [Linux quick start](release/LINUX-QUICKSTART.md).

The embedded OpenSSL reads no configuration file and ignores `OPENSSL_CONF`, in
the Debian packages too. Two builds of one commit give the same archive and
daemon when they use the same tools, home directory and source directory.

Package descriptions and dependencies must match the exact payload.
Production, platform, package/service and release-signature qualification
remain separate from these checks.

## ABI rules

The experimental library is unversioned `libyume.so`, not
`libyume.so.1`. It exports only the symbols in `src/abi/yume.map` and must not
be distributed as a frozen runtime package until its functional gates pass.
Every ABI change still synchronizes the public header, map, candidate Debian
symbols, strict C/C++ consumers, and [ABI.md](ABI.md). The CMake package,
pkg-config metadata and clean-prefix fixtures change with the same candidate. C++ engine and provider headers remain private.

YTP, config, ABI, provider, cryptographic backend, and evidence profile have
independent versions. Package version changes must not silently change any
wire or ABI axis.

## Source and provenance

The deterministic source dependency record is
`docs/release/SBOM.spdx.json`. Run:

```bash
python3 scripts/check_dependency_sbom.py --check
python3 scripts/yume_dependencies.py verify
```

The manifest distinguishes a minimum compatible version from the exact bundled
source version. It also records downstream patch-series licensing separately
from the upstream source license; the generated SPDX conclusion combines both
for a modified source. These checks validate declared source metadata and
reproduce the checked-in inventory. They do not establish source ancestry and
do not constitute a binary SBOM, vulnerability assessment, license opinion, or
release signature. Candidate packages still require exact dependency, linkage,
reproducibility, signature, and installed-file evidence.
