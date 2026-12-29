#!/usr/bin/env python3
"""Exercise native release archives using compiled ELF contract fixtures."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

import package_linux_release as package
import release_build_info
import release_manifest
import release_preflight as preflight
import yume_capture_binary_provenance as provenance


class NativeReleasePackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workspace = tempfile.TemporaryDirectory(prefix="yume-package-test-")
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.root = Path(cls.workspace.name)
        cls.version = "0.3.0-dev1"
        cls.commit = "a" * 40
        cls.transport = package.active_profile_metadata()
        source = cls.root / "fixture.c"
        source.write_text(
            '#include <stdio.h>\n'
            'int main(void) {\n'
            '  volatile char stack_probe[16] = {0};\n'
            '  if (stack_probe[0]) return 2;\n'
            '  puts(PROGRAM " 0.3.0-dev1");\n'
            '  puts("transport YTP/1, config schema 1, suite ytp1-tls13-h2");\n'
            '  return 0;\n}\n', encoding="utf-8")
        for name in ("yume", "yumed", "yume-setup", "yume-doctor"):
            subprocess.run(
                ["cc", str(source), f'-DPROGRAM="{name}"',
                 "-fstack-protector-all", "-Wl,-z,relro,-z,now",
                 "-o", str(cls.root / name)],
                check=True, capture_output=True, text=True, timeout=30)
        for name in ("LICENSE", "NOTICES", "QUICKSTART"):
            (cls.root / name).write_text(f"Fixture {name}\n", encoding="utf-8")
        cls.build_dir = cls.root / "build"
        cls.write_build_directory("libcrypto.a", "libssl.a", "libnghttp2.a")

    @classmethod
    def write_build_directory(cls, *archives: str) -> None:
        """The parts of a CMake build directory that name its tools and archives."""
        prefix, compilers = cls.root / "prefix/lib", cls.build_dir / "CMakeFiles/3.28.3"
        for directory in (prefix / "pkgconfig", compilers, cls.root / "boost"):
            directory.mkdir(parents=True, exist_ok=True)
        openssl = preflight.openssl_dependency()["source_version"]
        for name, version in (("openssl", openssl), ("libnghttp2", "1.69.0")):
            (prefix / f"pkgconfig/{name}.pc").write_text(f"Name: {name}\nVersion: {version}\n")
        (cls.root / "boost/BoostConfigVersion.cmake").write_text("set(PACKAGE_VERSION 1.83.0)\n")
        (cls.build_dir / "CMakeCache.txt").write_text(
            f"Boost_DIR:PATH={cls.root / 'boost'}\nYUME_USE_BUNDLED_NLOHMANN:BOOL=ON\n"
            "CMAKE_CACHE_MAJOR_VERSION:INTERNAL=3\nCMAKE_CACHE_MINOR_VERSION:INTERNAL=28\n"
            "CMAKE_CACHE_PATCH_VERSION:INTERNAL=3\n")
        (compilers / "CMakeCXXCompiler.cmake").write_text(
            'set(CMAKE_CXX_COMPILER_ID "GNU")\nset(CMAKE_CXX_COMPILER_VERSION "13.3.0")\n'
            'set(CMAKE_LINKER "/usr/bin/ld")\n')
        linked = " ".join(str(prefix / name) for name in archives)
        (cls.build_dir / "build.ninja").write_text("".join(
            f"build bin/{name}: CXX_EXECUTABLE_LINKER__{name} x.o\n  FLAGS = -O3\n"
            f"  LINK_LIBRARIES = src/libyume_core.a  {linked}  -lz\n\n"
            for name in release_build_info.PROGRAMS))

    def setUp(self) -> None:
        self.output = tempfile.TemporaryDirectory(prefix="yume-package-output-")
        self.addCleanup(self.output.cleanup)
        self.output_dir = Path(self.output.name)
        self.args = argparse.Namespace(
            yume=self.root / "yume", yumed=self.root / "yumed",
            setup=self.root / "yume-setup", doctor=self.root / "yume-doctor",
            build_dir=self.build_dir,
            license=self.root / "LICENSE", notices=self.root / "NOTICES",
            quick_start=self.root / "QUICKSTART", output_dir=self.output_dir,
            version=self.version, source_commit=self.commit)

    def package(self) -> None:
        with mock.patch.object(package, "parse_args", return_value=self.args):
            with contextlib.redirect_stdout(io.StringIO()):
                package.main()

    def validate(self) -> dict[str, object]:
        preflight.validate_artifacts(
            self.output_dir, self.version, self.commit, self.transport)
        return preflight.validate_bundle(
            self.output_dir / package.BUNDLE_NAME,
            self.version, self.commit, self.transport)

    def rewrite_bundle(self, *, duplicate: bool = False,
                       wrong_identity: bool = False,
                       build: dict[str, object] | None = None,
                       root_mode: int | None = None,
                       root_is_file: bool = False) -> None:
        bundle = self.output_dir / package.BUNDLE_NAME
        with tarfile.open(bundle, "r:xz") as original:
            entries = [(member, original.extractfile(member).read()
                        if member.isfile() else None)
                       for member in original.getmembers()]
        with tarfile.open(bundle, "w:xz", format=tarfile.PAX_FORMAT) as changed:
            for member, payload in entries:
                if member.name == package.BUNDLE_DIRECTORY:
                    if root_mode is not None:
                        member.mode = root_mode
                    if root_is_file:
                        member.type = tarfile.REGTYPE
                        member.size = 0
                        payload = b""
                if (wrong_identity or build is not None) and member.name.endswith("/manifest.json"):
                    manifest = json.loads(payload)
                    if wrong_identity:
                        manifest["transport"] = "transport-v2"
                    if build is not None:
                        manifest["build"] = build
                    payload = json.dumps(manifest).encode()
                    member.size = len(payload)
                changed.addfile(member, io.BytesIO(payload) if payload is not None else None)
                if duplicate and member.name.endswith("/yume"):
                    changed.addfile(member, io.BytesIO(payload))

    def test_native_package_roundtrip_and_reproducible_archive(self) -> None:
        self.package()
        first = (self.output_dir / package.BUNDLE_NAME).read_bytes()
        manifest = self.validate()
        self.assertEqual(manifest["transport"], "YTP/1")
        names = {entry["file"] for entry in manifest["files"]}
        self.assertIn("yume-setup", names)
        self.assertIn("yume-doctor", names)
        self.assertNotIn("yume-chrome-tls-helper", names)
        self.assertNotIn("argon2", manifest["required_features"])
        self.package()
        self.assertEqual(first, (self.output_dir / package.BUNDLE_NAME).read_bytes())

    def test_reference_binary_identity_is_rejected(self) -> None:
        with mock.patch.object(package, "version_output", return_value=(
                f"yume {self.version}\ntransport-v2 wire 0.2.0-dev6")):
            with self.assertRaisesRegex(SystemExit, "not the native"):
                self.package()
        self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_missing_provisioner_is_rejected(self) -> None:
        self.args.setup = self.root / "absent-tool"
        with self.assertRaisesRegex(SystemExit, "Missing regular schema-1 setup"):
            self.package()

    def test_script_provisioner_is_rejected(self) -> None:
        # A release ships native setup and doctor programs, never a script
        # that needs an interpreter and an openssl command at run time.
        script = self.root / "yume-doctor.py"
        script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        script.chmod(0o755)
        self.args.doctor = script
        with self.assertRaisesRegex(SystemExit, "schema-1 doctor program is not ELF"):
            self.package()
        self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_duplicate_archive_member_is_rejected(self) -> None:
        self.package()
        self.rewrite_bundle(duplicate=True)
        with self.assertRaisesRegex(SystemExit, "unexpected files"):
            self.validate()

    def test_unsafe_archive_root_is_rejected(self) -> None:
        for changes in ({"root_mode": 0o777}, {"root_is_file": True}):
            with self.subTest(changes=changes):
                self.package()
                self.rewrite_bundle(**changes)
                with self.assertRaisesRegex(SystemExit, "root"):
                    self.validate()

    def test_reference_manifest_identity_is_rejected(self) -> None:
        self.package()
        self.rewrite_bundle(wrong_identity=True)
        with self.assertRaisesRegex(SystemExit, "native schema-1"):
            self.validate()

    def test_build_description_names_tools_and_libraries(self) -> None:
        self.package()
        build = self.validate()["build"]
        self.assertEqual(build["toolchain"]["cxx_compiler"], "GNU 13.3.0")
        self.assertEqual(build["toolchain"]["cmake"], "3.28.3")
        self.assertEqual(build["header_libraries"]["boost"], "1.83.0")
        openssl = preflight.openssl_dependency()["source_version"]
        for name in release_build_info.PROGRAMS:
            with self.subTest(program=name):
                program = build["programs"][name]
                self.assertEqual(program["loads"], ["libc.so.6"])
                self.assertIn("GLIBC", program["minimum_versions"])
                self.assertEqual(program["embeds"], {"nghttp2": "1.69.0", "openssl": openssl})

    def test_build_description_must_match_the_programs(self) -> None:
        self.package()
        build = self.validate()["build"]
        def changed(program: str, key: str, value: object) -> dict[str, object]:
            copy = json.loads(json.dumps(build))
            copy["programs"][program][key] = value
            return copy
        for description, message in (
                ({}, "missing or incomplete"),
                ({**build, "toolchain": {}}, "incomplete toolchain"),
                (changed("yumed", "loads", ["libc.so.6", "libz.so.1"]), "yumed differs"),
                (changed("yume", "minimum_versions", {"GLIBC": "2.0"}), "yume differs"),
                (changed("yume-setup", "embeds", {"openssl": "3.5.0"}), "pinned OpenSSL"),
                (changed("yume", "embeds", {"openssl": build["programs"]["yume"]["embeds"]["openssl"]}),
                 "embed or load nghttp2")):
            with self.subTest(message=message):
                self.package()
                self.rewrite_bundle(build=description)
                with self.assertRaisesRegex(SystemExit, message):
                    self.validate()

    def test_undeclared_embedded_library_is_rejected(self) -> None:
        self.write_build_directory("libcrypto.a", "libssl.a", "libnghttp2.a", "libextra.a")
        self.addCleanup(self.write_build_directory, "libcrypto.a", "libssl.a", "libnghttp2.a")
        with self.assertRaisesRegex(SystemExit, "undeclared library: libextra.a"):
            self.package()
        self.assertEqual(list(self.output_dir.iterdir()), [])

    def test_undeclared_loaded_library_is_rejected(self) -> None:
        allowed = release_build_info.LOADABLE_LIBRARIES - {"libc.so.6"}
        with mock.patch.object(release_build_info, "LOADABLE_LIBRARIES", allowed):
            with self.assertRaisesRegex(SystemExit, "undeclared libraries: libc.so.6"):
                self.package()

    def test_changed_server_is_rejected(self) -> None:
        self.package()
        with (self.output_dir / package.SERVER_NAME).open("ab") as handle:
            handle.write(b"tampered")
        with self.assertRaisesRegex(SystemExit, "SHA-256 mismatch|size mismatch"):
            self.validate()

    def test_capture_provenance_uses_native_bundle_contract(self) -> None:
        self.package()
        with mock.patch.object(provenance, "source_version", return_value=self.version):
            digests = provenance.validate_capture_binaries(
                self.output_dir / package.BUNDLE_NAME, self.args.yume, self.args.yumed,
                self.commit)
        self.assertEqual(digests, (package.sha256_file(self.args.yume),
                                   package.sha256_file(self.args.yumed)))

    def test_release_index_does_not_invent_library_features(self) -> None:
        self.package()
        bundle_manifest = self.validate()
        manifest = release_manifest.build_manifest(self.output_dir, None)
        entries = {entry["file"]: entry for entry in manifest["files"]}
        self.assertEqual(set(entries), {package.BUNDLE_NAME, package.SERVER_NAME})
        for name, component, linkage in (
                (package.BUNDLE_NAME, "yume", "bundle"),
                (package.SERVER_NAME, "yumed", "dynamic")):
            with self.subTest(artifact=name):
                entry = entries[name]
                self.assertEqual(entry["component"], component)
                self.assertEqual(entry["arch"], "amd64")
                self.assertEqual(entry["os"], "linux")
                self.assertEqual(entry["linkage"], linkage)
                self.assertEqual(entry["sha256"],
                                 package.sha256_file(self.output_dir / name))
                self.assertNotIn("features", entry)
        # The validated package contract owns primitive support. Native PQ
        # support does not establish an Argon2, liboqs or liblzma dependency.
        self.assertTrue(bundle_manifest["required_features"]["post_quantum"])


class NativeLaneGuardTests(unittest.TestCase):
    """The CI lanes that build the native graph embed the patched OpenSSL."""

    SETUP = ("source scripts/ensure-openssl.sh\n"
             "          yume_openssl_ensure\n"
             "          source scripts/ensure-nghttp2.sh\n"
             "          yume_nghttp2_ensure")

    def lane(self, *options: str, setup: bool = True, name: str = "candidate") -> str:
        text = f"  {name}:\n    steps:\n      - run: |\n"
        if setup:
            text += f"          {self.SETUP}\n"
        body = " \\\n            ".join(options)
        return text + "          cmake -S . -B build \\\n            " + body + "\n"

    def native(self) -> str:
        return "jobs:\n" + "".join(self.lane("-DYUME_STATIC_OPENSSL=ON", name=name)
                                   for name in ("release", "sanitize", "thread-sanitize"))

    def test_three_native_lanes_pass(self) -> None:
        preflight.check_native_lanes(self.native(), self.SETUP)

    def test_a_gui_lane_needs_no_openssl(self) -> None:
        gui = self.lane("-DYUME_BUILD_NATIVE_APPLICATION=OFF", "-DYUME_BUILD_GUI=ON",
                        setup=False)
        preflight.check_native_lanes(self.native() + gui, self.SETUP)

    def test_a_native_lane_without_openssl_is_refused(self) -> None:
        bare = self.lane("-DYUME_BUILD_GUI=ON", setup=False)
        with self.assertRaises(SystemExit):
            preflight.check_native_lanes(self.native() + bare, self.SETUP)
        unembedded = self.lane("-DYUME_STATIC_OPENSSL=OFF")
        with self.assertRaises(SystemExit):
            preflight.check_native_lanes(self.native() + unembedded, self.SETUP)

    def test_sdk_only_builds_use_native_dependencies(self) -> None:
        sdk = ("-DYUME_BUILD_NATIVE_APPLICATION=OFF", "-DYUME_BUILD_SHARED_ABI=ON")
        preflight.check_native_lanes(self.native() + self.lane(*sdk, "-DYUME_STATIC_OPENSSL=ON"),
                                     self.SETUP)
        for setup, linkage in ((False, "ON"), (True, "OFF")):
            with self.subTest(setup=setup, linkage=linkage), self.assertRaises(SystemExit):
                lane = self.lane(*sdk, f"-DYUME_STATIC_OPENSSL={linkage}", setup=setup)
                preflight.check_native_lanes(self.native() + lane, self.SETUP)

    def test_setup_in_another_job_cannot_qualify_a_native_job(self) -> None:
        gui = self.lane("-DYUME_BUILD_NATIVE_APPLICATION=OFF", name="gui")
        native = self.lane("-DYUME_STATIC_OPENSSL=ON", setup=False)
        with self.assertRaises(SystemExit):
            preflight.check_native_lanes(self.native() + gui + native, self.SETUP)

    def test_the_real_workflow_passes(self) -> None:
        ci_yml = (preflight.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        preflight.check_native_lanes(ci_yml, self.SETUP)


class ReleaseWorkflowTests(unittest.TestCase):
    """Execute the dispatch guards without building or contacting GitHub."""

    @staticmethod
    def step_script(name: str) -> str:
        workflow = (preflight.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        step = workflow.split(f"      - name: {name}\n", 1)[1]
        lines = step.split("        run: |\n", 1)[1].splitlines()
        script = []
        for line in lines:
            if line and not line.startswith("          "):
                break
            script.append(line[10:])
        return "\n".join(script)

    def dispatch(self, **overrides: str) -> tuple[subprocess.CompletedProcess, list[str]]:
        with tempfile.TemporaryDirectory(prefix="yume-release-dispatch-") as directory:
            root = Path(directory)
            tool = root / "python3"
            tool.write_text(
                "#!/usr/bin/python3\n"
                "import json, os, pathlib, sys\n"
                "pathlib.Path(os.environ['CALL_LOG']).write_text(json.dumps(sys.argv[1:]))\n",
                encoding="utf-8")
            tool.chmod(0o700)
            log = root / "call.json"
            env = dict(os.environ, PATH=f"{root}:/usr/bin:/bin", CALL_LOG=str(log),
                       GITHUB_REF="refs/heads/main", YUME_RELEASE_PROFILE=preflight.PROFILE,
                       YUME_RELEASE_TAG="v0.3.0-rc1", YUME_PUBLISH="false",
                       YUME_RC_GATES_APPROVED="false")
            env.update(overrides)
            result = subprocess.run(
                ["bash", "-c", self.step_script("Validate release source and approvals")],
                cwd=root, env=env, capture_output=True, text=True, timeout=10)
            return result, json.loads(log.read_text()) if log.exists() else []

    def test_host_check_does_not_depend_on_pipe_timing(self) -> None:
        # Under pipefail a reader that stops early fails the step at random,
        # because the writer before it can end with SIGPIPE.
        script = self.step_script("Verify host lane")
        self.assertIn("set -euo pipefail", script)
        self.assertNotIn("|", script)
        if os.uname().machine == "x86_64":
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_dispatch_requires_the_main_branch(self) -> None:
        for ref in ("refs/heads/DEV", "refs/tags/main"):
            with self.subTest(ref=ref):
                result, calls = self.dispatch(GITHUB_REF=ref)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("must be started from main", result.stderr)
                self.assertEqual(calls, [])

    def test_unapproved_publication_is_refused_before_preflight(self) -> None:
        result, calls = self.dispatch(YUME_PUBLISH="true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("requires every documented RC gate", result.stderr)
        self.assertEqual(calls, [])

    def test_approved_publication_and_dry_run_reach_preflight(self) -> None:
        for publish, approved in (("false", "false"), ("true", "true")):
            with self.subTest(publish=publish):
                result, calls = self.dispatch(YUME_PUBLISH=publish, YUME_RC_GATES_APPROVED=approved)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(calls, ["scripts/release_preflight.py", "--profile",
                                         preflight.PROFILE, "--tag", "v0.3.0-rc1"])

    def test_tag_input_is_forwarded_as_one_literal_argument(self) -> None:
        tag = 'v0.3.0-rc1"; exit 19; # $(exit 20) `exit 21`'
        result, calls = self.dispatch(YUME_RELEASE_TAG=tag)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-2:], ["--tag", tag])

    def test_publication_uses_the_integrity_helpers(self) -> None:
        signing = self.step_script("Sign artifacts and finalize the signed manifest")
        upload = self.step_script("Attach to existing release")
        self.assertIn('release_integrity.py sign artifacts "${YUME_RELEASE_TAG}"', signing)
        self.assertIn('release_integrity.py upload artifacts "${YUME_RELEASE_TAG}"', upload)
        workflow = (preflight.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("GPG_PRIVATE_KEY: ${{ secrets.GPG_PRIVATE_KEY }}", workflow)
        self.assertEqual(workflow.count("ref: ${{ github.sha }}"), 3)
        self.assertEqual(workflow.count("persist-credentials: false"), 3)
        self.assertNotIn("independent_security_review", workflow)
        self.assertNotIn("--clobber", workflow)


class DependencyFallbackTests(unittest.TestCase):
    """The source fallbacks stop at the first failed step and leave no prefix.

    Their callers test the fallback's status, which turns set -e off inside
    it, so each run reproduces that context with ``|| echo refused``. Fake
    curl, make and cmake stand in for the network and the builds.
    """

    CURL = """#!/bin/sh
[ -n "$FAKE_TARBALL" ] || exit 22
while [ $# -gt 1 ]
do
    if [ "$1" = "--output" ]
    then
        exec cp "$FAKE_TARBALL" "$2"
    fi
    shift
done
exit 22
"""
    # OpenSSL: Configure records the prefix, the build passes and install_sw
    # fails after creating part of the prefix.
    CONFIGURE = """#!/bin/sh
for arg in "$@"
do
    if [ "${arg#--prefix=}" != "$arg" ]
    then
        printf '%s\\n' "${arg#--prefix=}" > prefix.txt
    fi
done
"""
    MAKE = """#!/bin/sh
if [ "$1" = "install_sw" ]
then
    mkdir -p "$(cat prefix.txt)/ssl" "$(cat prefix.txt)/bin"
    exit 2
fi
"""
    # nghttp2: configuring and building pass, installing fails after writing
    # the pkg-config file that detection reads.
    CMAKE = """#!/bin/sh
if [ "$1" = "-S" ]
then
    mkdir -p "$4"
    for arg in "$@"
    do
        if [ "${arg#-DCMAKE_INSTALL_PREFIX=}" != "$arg" ]
        then
            printf '%s\\n' "${arg#-DCMAKE_INSTALL_PREFIX=}" > "$4/prefix.txt"
        fi
    done
elif [ "$1" = "--install" ]
then
    mkdir -p "$(cat "$2/prefix.txt")/lib/pkgconfig"
    touch "$(cat "$2/prefix.txt")/lib/pkgconfig/libnghttp2.pc"
    exit 2
fi
"""

    def fallback(self, script: str, hash_name: str, call: str,
                 source: dict[str, str] | None) -> tuple[str, list[str]]:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            for name, text in (("curl", self.CURL), ("make", self.MAKE), ("cmake", self.CMAKE)):
                (bin_dir / name).write_text(text, encoding="utf-8")
                (bin_dir / name).chmod(0o700)
            env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": temp, "TMPDIR": temp}
            digest = "0" * 64
            if source is not None:
                tarball = root / "source.tar.gz"
                with tarfile.open(tarball, "w:gz") as archive:
                    for name, text in source.items():
                        data = text.encode("utf-8")
                        info = tarfile.TarInfo(f"source/{name}")
                        info.size = len(data)
                        info.mode = 0o755
                        archive.addfile(info, io.BytesIO(data))
                env["FAKE_TARBALL"] = str(tarball)
                digest = hashlib.sha256(tarball.read_bytes()).hexdigest()
            cache = root / "cache"
            text = f"source {script}\n{hash_name}={digest}\n{call} || echo refused\n"
            result = subprocess.run(["bash", "-c", text, "fallback", str(cache)],
                                    cwd=preflight.ROOT, env=env, capture_output=True,
                                    text=True, timeout=60, check=False)
            return result.stdout + result.stderr, sorted(p.name for p in cache.iterdir())

    def openssl(self, source: dict[str, str] | None) -> tuple[str, list[str]]:
        prefix = '"$1/openssl-${YUME_OPENSSL_SOURCE_VERSION}-test"'
        return self.fallback("scripts/ensure-openssl.sh", "YUME_OPENSSL_SOURCE_SHA256",
                             f'yume_openssl_build_fallback "$1" {prefix} /nonexistent', source)

    def nghttp2(self, source: dict[str, str] | None) -> tuple[str, list[str]]:
        return self.fallback("scripts/ensure-nghttp2.sh", "YUME_NGHTTP2_SOURCE_SHA256",
                             'yume_nghttp2_build_fallback "$1" "$1/nghttp2-test"', source)

    def test_a_failed_download_is_named(self) -> None:
        for label, run in (("OpenSSL", self.openssl), ("nghttp2", self.nghttp2)):
            output, entries = run(None)
            self.assertIn(f"Could not download the {label}", output)
            self.assertIn("refused", output)
            self.assertNotIn("sha256sum or shasum", output)
            self.assertEqual(entries, ["downloads", "locks"])

    def test_openssl_reads_no_configuration_and_takes_its_source_date(self) -> None:
        # The archive's files carry the date 0, so a build that recorded the
        # current time would print another number.
        configure = '#!/bin/sh\necho "date=$SOURCE_DATE_EPOCH options=$*"\n' + (
            self.CONFIGURE.split("\n", 1)[1])
        output, _ = self.openssl({"Configure": configure, "VERSION.dat": "MAJOR=3\n",
                                  "apps/openssl.cnf": "# fake\n"})
        self.assertRegex(output, r"date=0 options=.* no-autoload-config ")

    def test_nghttp2_does_not_record_its_temporary_directory(self) -> None:
        with mock.patch.object(type(self), "CMAKE", self.CMAKE.replace(
                "#!/bin/sh\n", '#!/bin/sh\necho "flags=$CFLAGS source=$2"\n', 1)):
            output, _ = self.nghttp2({"CMakeLists.txt": "# fake\n"})
        match = re.search(r"flags= *-ffile-prefix-map=(\S+)=nghttp2-[0-9.]+ source=(\S+)", output)
        self.assertIsNotNone(match, output)
        self.assertEqual(match.group(1), match.group(2))

    def test_a_failed_openssl_install_fails_and_leaves_no_prefix(self) -> None:
        output, entries = self.openssl({"Configure": self.CONFIGURE,
                                        "apps/openssl.cnf": "# fake\n"})
        self.assertIn("The OpenSSL 3.5.10 build failed", output)
        self.assertIn("refused", output)
        self.assertEqual(entries, ["downloads", "locks"])

    def test_a_failed_nghttp2_install_fails_and_leaves_no_prefix(self) -> None:
        output, entries = self.nghttp2({"CMakeLists.txt": "# fake\n"})
        self.assertIn("build failed", output)
        self.assertIn("refused", output)
        self.assertEqual(entries, ["downloads", "locks"])


if __name__ == "__main__":
    unittest.main()
