#!/usr/bin/env python3
"""Negative tests for bounded dependency and transport-profile metadata."""

from __future__ import annotations

import copy
import fnmatch
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from generate_transport_profiles import (  # noqa: E402
    DEFAULT_REGISTRY,
    ProfileError,
    active_profile_metadata,
    carrier_sections,
    generate,
)
import check_source_archive_listing as archive_boundary  # noqa: E402
from check_source_archive_listing import rejected_paths  # noqa: E402
from yume_dependencies import (  # noqa: E402
    DEFAULT_MANIFEST,
    DependencyError,
    load_dependencies,
)


def excluded_examples() -> list[str]:
    """One path for each entry the archive owner excludes.

    check_source_archive_listing.py owns the boundary, so the fixture and the
    Debian checks follow its sets rather than a list of their own. `.git`
    is left out because a fixture directory of that name would read as a
    nested repository.
    """
    paths = [f"{root}/file" for root in sorted(archive_boundary.FORBIDDEN_ROOTS)]
    for name in sorted(archive_boundary.FORBIDDEN_ANYWHERE - {".git"}):
        paths += [f"{name}/file", f"nested/{name}/file"]
    paths += [f"docs/{name}" for name in sorted(archive_boundary.FORBIDDEN_BASENAMES)]
    paths += sorted(archive_boundary.FORBIDDEN_ROOT_FILES)
    paths += [f"docs/example{suffix}" for suffix in archive_boundary.FORBIDDEN_SUFFIXES]
    paths += ["build/file", "build-release/file", "obj-x86_64-linux-gnu/file"]
    paths += ["/".join(parts) + "/file" for parts in archive_boundary.FORBIDDEN_PREFIXES]
    return paths


class MetadataTests(unittest.TestCase):
    def write_json(self, directory: pathlib.Path, name: str, value: object) -> pathlib.Path:
        path = directory / name
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def make_source_archive_fixture(self, root: pathlib.Path) -> None:
        (root / "scripts").mkdir(parents=True)
        (root / "src/common").mkdir(parents=True)
        (root / ".agents").mkdir()
        (root / ".private").mkdir()
        (root / ".secrets").mkdir()
        (root / ".pytest_cache").mkdir()
        (root / "docs/_site").mkdir(parents=True)
        (root / "nested/.secrets").mkdir(parents=True)
        (root / "website/_site").mkdir(parents=True)
        (root / "yume-bench-results").mkdir()
        shutil.copyfile(ROOT / "scripts/make_debian_orig.sh",
                        root / "scripts/make_debian_orig.sh")
        shutil.copyfile(ROOT / "scripts/check_source_archive_listing.py",
                        root / "scripts/check_source_archive_listing.py")
        (root / "src/common/version.hpp").write_text(
            'inline constexpr char kVersion[] = "0.3.0-dev1";\n',
            encoding="utf-8")
        (root / "README.md").write_text("public\n", encoding="utf-8")
        (root / "CONTRIBUTING.md").write_text("public untracked\n",
                                               encoding="utf-8")
        (root / "docs/AGENTS.md").write_text(
            "component guidance\n", encoding="utf-8")
        (root / "docs/_site/manual.txt").write_text(
            "legitimate nested name\n", encoding="utf-8")
        (root / "AGENTS.md").write_text("machine local\n", encoding="utf-8")
        (root / "AI_NOTES.md").write_text("machine local\n", encoding="utf-8")
        (root / "opencode.json").write_text("{}\n", encoding="utf-8")
        (root / ".agents/example.txt").write_text("agent\n", encoding="utf-8")
        (root / ".private/handoff.md").write_text("private\n", encoding="utf-8")
        (root / ".secrets/token").write_text("secret\n", encoding="utf-8")
        (root / "nested/.secrets/credential").write_text(
            "nested secret\n", encoding="utf-8")
        (root / ".pytest_cache/CACHEDIR.TAG").write_text(
            "cache\n", encoding="utf-8")
        (root / "website/_site/index.html").write_text(
            "generated\n", encoding="utf-8")
        (root / "yume-bench-results/report.json").write_text(
            "{}\n", encoding="utf-8")
        (root / ".DS_Store").write_text("metadata\n", encoding="utf-8")
        for relative in excluded_examples():
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            if not path.exists():
                path.write_text("excluded\n", encoding="utf-8")

    def create_source_archive(
            self, root: pathlib.Path,
            environment_overrides: dict[str, str] | None = None) -> list[str]:
        environment = dict(os.environ)
        environment["SOURCE_DATE_EPOCH"] = "0"
        if environment_overrides:
            environment.update(environment_overrides)
        result = subprocess.run(
            ["bash", str(root / "scripts/make_debian_orig.sh")],
            check=True, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=environment)
        archive = pathlib.Path(result.stdout.strip())
        with tarfile.open(archive, "r:xz") as handle:
            return handle.getnames()

    def assert_source_archive_boundary(self, names: list[str]) -> None:
        prefix = "yume-0.3.0~dev1"
        self.assertIn(f"{prefix}/README.md", names)
        self.assertIn(f"{prefix}/docs/AGENTS.md", names)
        self.assertIn(f"{prefix}/docs/_site/manual.txt", names)
        # The archive creator's own filter left out every path its owner
        # excludes. A gap would have failed creation at validation instead.
        self.assertEqual(rejected_paths(names, prefix), [])
        for relative in excluded_examples():
            self.assertNotIn(f"{prefix}/{relative}", names)

    def test_openssl_patches_carry_context(self) -> None:
        """A hunk without context lands by line number, wherever that is."""
        directory = ROOT / "patches/openssl"
        series = (directory / "series").read_text(encoding="utf-8").splitlines()
        names = [line for line in series if line and not line.startswith("#")]
        self.assertTrue(names)
        for name in names:
            text = (directory / name).read_text(encoding="utf-8")
            hunks = re.split(r"^(?=@@ )", text, flags=re.M)[1:]
            self.assertTrue(hunks, name)
            for hunk in hunks:
                with self.subTest(patch=name, hunk=hunk.splitlines()[0]):
                    body = hunk.splitlines()[1:]
                    # An empty line is a blank context line without its space.
                    self.assertGreaterEqual(
                        sum(line[:1] in ("", " ") for line in body), 3)

    def test_current_metadata_is_coherent(self) -> None:
        dependencies = load_dependencies()
        self.assertRegex(dependencies["basefwx"]["revision"], r"^[0-9a-f]{40}$")
        self.assertEqual(dependencies["openssl"]["minimum_version"], "3.5.0")
        self.assertEqual(dependencies["openssl"]["source_version"], "3.5.10")
        self.assertEqual(
            dependencies["openssl"]["revision"],
            "938b2b47eb2a7c2d12fd0f23aa14b560249883ca",
        )
        self.assertEqual(dependencies["openssl"]["patch_series"],
                         "patches/openssl/series")
        self.assertEqual(dependencies["openssl"]["patch_license"],
                         "AGPL-3.0-or-later")
        series = ROOT / dependencies["openssl"]["patch_series"]
        self.assertTrue(series.is_file())
        self.assertIn("0001-yume-chrome-clienthello.patch",
                      series.read_text(encoding="utf-8"))
        sbom = json.loads(
            (ROOT / "docs/release/SBOM.spdx.json").read_text(encoding="utf-8")
        )
        openssl_package = next(
            package for package in sbom["packages"]
            if package["name"] == "openssl"
        )
        self.assertEqual(openssl_package["versionInfo"], "3.5.10")
        self.assertEqual(openssl_package["licenseDeclared"], "Apache-2.0")
        self.assertEqual(
            openssl_package["licenseConcluded"],
            "Apache-2.0 AND AGPL-3.0-or-later",
        )
        self.assertIn("patches/openssl/series", openssl_package["comment"])
        self.assertEqual(dependencies["liboqs"]["minimum_version"], "0.16.0")
        self.assertEqual(
            dependencies["liboqs"]["revision"],
            "5a1a854b0dc9f2141bdc771c555ee60c37950183",
        )
        profile = active_profile_metadata()
        registry = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        self.assertEqual(profile["id"], registry["active_profile"])
        self.assertTrue(profile["fixture"].is_dir())
        self.assertTrue(profile["http2_profile"].is_file())
        self.assertTrue(profile["tls_wire_profile"].is_file())
        self.assertGreaterEqual(len(profile["tls_wire_candidates"]), 1)

    def test_reader_facing_docs_state_the_product_version(self) -> None:
        """The website and vcpkg had drift checks and the front-door documents
        did not, so they drifted into labelling the binaries with a wire
        version. The product version is derived here rather than hardcoded
        so a version bump forces these documents forward."""
        version_header = (ROOT / "src/common/version.hpp").read_text(encoding="utf-8")
        product = re.search(
            r'kVersion\[\]\s*=\s*"([^"]+)";', version_header
        ).group(1)

        for relative in ("README.md", "docs/README.md",
                         "docs/IMPLEMENTATION_STATUS.md"):
            text = (ROOT / relative).read_text(encoding="utf-8")
            # assertTrue, not assertIn: a failed assertIn would dump the
            # whole document into the report.
            self.assertTrue(
                product in text,
                f"{relative} must state the product version {product}")

    def test_manual_pages_state_the_product_version(self) -> None:
        """The roff header names the product a page belongs to. It once
        carried a wire version, so pin it to the product version."""
        version_header = (ROOT / "src/common/version.hpp").read_text(encoding="utf-8")
        product = re.search(
            r'kVersion\[\]\s*=\s*"([^"]+)";', version_header
        ).group(1)
        pages = sorted((ROOT / "docs/man").glob("*.[18]"))
        self.assertTrue(pages)
        for page in pages:
            relative = page.relative_to(ROOT).as_posix()
            lines = page.read_text(encoding="utf-8").splitlines()
            first_line = next(line for line in lines if not line.startswith('.\\"'))
            self.assertTrue(
                first_line.startswith(".TH "),
                f"{relative} must open with a .TH header after its provenance comment")
            self.assertIn(
                f'"YUME {product}"', first_line,
                f"{relative} header must name product version {product}")

    def test_product_and_transport_versions_are_coherent(self) -> None:
        version_header = (ROOT / "src/common/version.hpp").read_text(encoding="utf-8")
        self.assertIn('kVersion[] = "0.3.0-dev1"', version_header)
        self.assertIn('kYtpVersion = "YTP/1"', version_header)
        self.assertIn("kYtpVersionNumber = 1", version_header)
        self.assertIn('kYtpMaturity = "experimental"', version_header)
        self.assertIn("kConfigSchema = 1", version_header)
        self.assertIn("kAbiVersion = 1", version_header)
        self.assertIn('kTransportSuite = "ytp1-tls13-h2"', version_header)
        vcpkg = json.loads((ROOT / "vcpkg.json").read_text(encoding="utf-8"))
        self.assertEqual(vcpkg["version-string"], "0.3.0-dev1")

        # yume-setup writes kits from these constants, so a kit's manifest
        # and configurations name the same versions.
        layout = (ROOT / "src/setup/kit_layout.cpp").read_text(encoding="utf-8")
        for constant in ("kVersion", "kEvidenceProfile", "kTransportSuite",
                         "kSecureChannelProvider", "kFrontDoorProvider", "kCarrierProvider",
                         "kSessionComponent", "kConfigSchema", "kAbiVersion"):
            self.assertIn(constant, layout)

    def test_runnable_transport_and_experimental_surfaces_are_separated(self) -> None:
        cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertNotIn("YUME_BUILD_TRANSPORT_V2", cmake)
        self.assertRegex(
            cmake,
            r'option\(YUME_BUILD_SHARED_ABI[\s\S]*?\n\s*OFF\)',
        )
        self.assertNotIn("YUME_BUILD_LEGACY_02", cmake)

        source_cmake = (ROOT / "src/CMakeLists.txt").read_text(
            encoding="utf-8")
        self.assertNotIn("YUME_BUILD_TRANSPORT_V2", source_cmake)
        self.assertIn("install(TARGETS yume-setup yume-doctor", source_cmake)
        # The development candidate deliberately has no numbered SONAME,
        # but it still needs the normal unversioned ELF SONAME so consumers do
        # not record a build-directory-relative DT_NEEDED entry.
        self.assertNotIn("NO_SONAME ON", source_cmake)
        self.assertNotIn("SOVERSION 1", source_cmake)
        self.assertIn("if(YUME_INSTALL_EXPERIMENTAL_SDK)", source_cmake)
        self.assertIn("install(TARGETS yume_abi", source_cmake)

        control = (ROOT / "debian/control").read_text(encoding="utf-8")
        rules = (ROOT / "debian/rules").read_text(encoding="utf-8")
        self.assertNotIn("Package: libyume1", control)
        self.assertNotIn("Package: libyume-dev", control)
        self.assertIn("Package: yume\n", control)
        self.assertIn("Package: yume-daemon\n", control)
        self.assertIn("-DYUME_BUILD_NATIVE_APPLICATION=ON", rules)
        self.assertNotIn("YUME_BUILD_TRANSPORT_V2", rules)
        self.assertNotIn("Package: yume-gui", control)
        self.assertIn("-DYUME_BUILD_SHARED_ABI=OFF", rules)
        self.assertIn("-DYUME_STATIC_OPENSSL=ON", rules)
        # The packages embed OpenSSL, so they neither build against nor
        # replace the system's.
        self.assertNotIn("libssl", control)

    def test_build_scripts_pass_only_defined_cmake_variables(self) -> None:
        """A removed option passed on a command line is silently ignored, so
        every YUME variable a workflow or Debian configure sets must be one
        the build still defines."""
        defined: set[str] = set()
        for source in (ROOT / "CMakeLists.txt", ROOT / "src/CMakeLists.txt",
                       *sorted((ROOT / "cmake").glob("*.cmake"))):
            text = source.read_text(encoding="utf-8")
            defined.update(re.findall(r"option\((YUME_[A-Z0-9_]+)", text))
            defined.update(re.findall(r"set\((YUME_[A-Z0-9_]+)\s[^)]*CACHE", text))
        self.assertIn("YUME_BUILD_NATIVE_APPLICATION", defined)
        commands: list[tuple[str, str]] = []
        for workflow in sorted((ROOT / ".github/workflows").glob("*.yml")):
            text = workflow.read_text(encoding="utf-8")
            commands.extend(
                (workflow.name, command) for command in
                re.findall(r"cmake -S \. -B [^\n]*(?:\n[^\n]+)*", text))
        commands.append(("debian/rules",
                         (ROOT / "debian/rules").read_text(encoding="utf-8")))
        self.assertGreaterEqual(len(commands), 5)
        for origin, command in commands:
            for name in re.findall(r"-D(YUME_[A-Z0-9_]+)=", command):
                self.assertIn(name, defined, f"{origin} sets undefined {name}")

    def test_full_test_runs_have_the_pinned_node(self) -> None:
        """The cover tools' tests need the Node their profile pins, so every
        job that runs the whole suite prepares it first."""
        checked = 0
        for workflow in sorted((ROOT / ".github/workflows").glob("*.yml")):
            jobs = re.split(r"(?m)^  (?=[\w-]+:$)", workflow.read_text(encoding="utf-8"))
            for job in jobs:
                suite = re.search(r"(?m)^.*\bctest --test-dir (?!.* -L ).*$", job)
                if suite is None:
                    continue
                checked += 1
                name = f"{workflow.name} {job.split(':', 1)[0]}"
                self.assertIn("yume_node_ensure\n", job[:suite.start()], name)
                self.assertIn('YUME_NODE_EXECUTABLE=${YUME_NODE_EXECUTABLE}" >> "$GITHUB_ENV"',
                              job[:suite.start()], name)
        self.assertGreaterEqual(checked, 5)

    def test_debian_daemon_bootstrap_contract_is_complete(self) -> None:
        config = json.loads(
            (ROOT / "debian/yumed.json").read_text(encoding="utf-8"))
        # tests/test_yume_doctor.py parses this file with the native parser.
        self.assertEqual(config["role"], "server")
        self.assertEqual(config["schema"], 1)
        self.assertEqual(config["cover"]["root"], {"file": "cover-site"})
        for adapter in config["adapters"]:
            self.assertNotIn("lists", adapter.get("destinations", {}))
        unit = (ROOT / "debian/yume-daemon.yumed.service").read_text(
            encoding="utf-8")
        for reference in config["credentials"].values():
            self.assertIn(
                f"ConditionPathExists=/etc/yume/{reference['file']}", unit)
        self.assertIn("--config /etc/yume/yumed.json --validate", unit)
        rules = (ROOT / "debian/rules").read_text(encoding="utf-8")
        self.assertIn("--no-enable --no-start", rules)
        readme = (ROOT / "debian/yume-daemon.README.Debian").read_text(
            encoding="utf-8")
        self.assertIn("owned by yume with mode 0600", readme)
        self.assertIn("yume-doctor --config /etc/yume/yumed.json", readme)
        self.assertIn("/var/lib/yume/cluster-state.json", readme)
        self.assertIn("/etc/yume` read-only", readme)
        self.assertIn("--name=yume-module@ --no-enable --no-start", rules)
        socket_unit = (ROOT / "debian/yume-daemon.yume-module@.socket").read_text(
            encoding="utf-8")
        for line in ("ListenStream=/run/yume-modules/%i.sock", "SocketUser=yume",
                     "SocketMode=0600", "DirectoryMode=0755"):
            self.assertIn(line + "\n", socket_unit)
        module_unit = (ROOT / "debian/yume-daemon.yume-module@.service").read_text(
            encoding="utf-8")
        # A module never runs as the daemon's user or reaches its files.
        for line in ("DynamicUser=true", "NoNewPrivileges=true", "CapabilityBoundingSet=",
                     "PrivateNetwork=true", "Requires=yume-module@%i.socket"):
            self.assertIn(line + "\n", module_unit)
        self.assertIn("-/etc/yume ", module_unit)
        self.assertNotIn("\nUser=yume\n", module_unit)
        self.assertIn("\nUser=yume-module-%i\n", module_unit)
        self.assertIn("systemctl enable --now yume-module@echo.socket", readme)

    @unittest.skipUnless(shutil.which("dh"), "debhelper is needed to inspect its actual sequence")
    def test_debian_creates_service_user_before_tmpfiles(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            shutil.copytree(ROOT / "debian", root / "debian")
            result = subprocess.run(
                ["dh", "binary", "--no-act", "--buildsystem=cmake"],
                cwd=root, capture_output=True, text=True, timeout=30,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            sequence = result.stdout.splitlines()
            users = next((i for i, line in enumerate(sequence)
                          if line.strip().startswith("dh_installsysusers ")), None)
            tmpfiles = next((i for i, line in enumerate(sequence)
                             if line.strip().startswith("dh_installtmpfiles ")), None)
            self.assertIsNotNone(users, "the package must create its service account on install")
            self.assertIsNotNone(tmpfiles, "the package must create its service directories")
            self.assertLess(users, tmpfiles, "tmpfiles needs the service account first")

    @unittest.skipUnless(shutil.which("dh_installsystemd"), "debhelper generates the maintainer scripts")
    def test_debian_maintainer_scripts_preserve_explicit_start(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            shutil.copytree(ROOT / "debian", root / "debian")
            for command in (
                    ["make", "-f", "debian/rules", "override_dh_installsystemd"],
                    ["dh_installdeb", "-pyume-daemon"]):
                result = subprocess.run(command, cwd=root, capture_output=True,
                                        text=True, timeout=30, check=False,
                                        env=dict(os.environ, DEB_RULES_REQUIRES_ROOT="no"))
                self.assertEqual(result.returncode, 0, result.stderr)
            scripts = root / "debian/yume-daemon/DEBIAN"
            postinst = (scripts / "postinst").read_text(encoding="utf-8")
            self.assertIn('if [ -n "$2" ]; then', postinst)
            self.assertIn("deb-systemd-invoke try-restart 'yumed.service'", postinst)
            preinst = scripts / "preinst"
            self.assertFalse(preinst.exists(), "upgrade must keep the daemon up until configuration")
            prerm = scripts / "prerm"
            self.assertTrue(prerm.is_file(), "removal needs to stop running units")
            removal = prerm.read_text(encoding="utf-8")
            self.assertIn('[ "$1" = remove ]', removal)
            self.assertIn('[ -z "${DPKG_ROOT:-}" ]', removal)
            self.assertIn("deb-systemd-invoke stop yumed.service "
                          "'yume-module@*.socket' 'yume-module@*.service'", removal)

    @unittest.skipUnless(shutil.which("dpkg-buildflags"), "the package rules read dpkg's build flags")
    def test_debian_build_takes_openssl_from_its_source_package(self) -> None:
        helper = (ROOT / "scripts/ensure-openssl.sh").read_text(encoding="utf-8")
        version = re.search(r'^YUME_OPENSSL_SOURCE_VERSION="([^"]+)"$', helper, re.M).group(1)
        for shipped in (False, True):
            with self.subTest(shipped=shipped), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary)
                shutil.copytree(ROOT / "debian", root / "debian")
                (root / "scripts").mkdir()
                # The stand-in records what the real helper would receive.
                (root / "scripts/ensure-openssl.sh").write_text(
                    f'YUME_OPENSSL_SOURCE_VERSION="{version}"\n'
                    'yume_openssl_ensure() {\n'
                    '    cat "$YUME_CACHE_ROOT"/downloads/* >> events\n'
                    '    echo "jobs=$YUME_OPENSSL_BUILD_JOBS flags=$CFLAGS" >> events\n'
                    '}\n', encoding="utf-8")
                if shipped:
                    (root / "openssl").mkdir()
                    (root / f"openssl/openssl-{version}.tar.gz").write_text(
                        "shipped archive\n", encoding="utf-8")
                programs = root / "programs"
                programs.mkdir()
                configure = programs / "dh_auto_configure"
                configure.write_text('#!/bin/sh\necho "configure $*" >> events\n', encoding="utf-8")
                configure.chmod(0o755)
                result = subprocess.run(
                    ["make", "-f", "debian/rules", "override_dh_auto_configure"],
                    cwd=root, capture_output=True, text=True, timeout=30, check=False,
                    env=dict(os.environ, DEB_BUILD_OPTIONS="parallel=3",
                             PATH=str(programs) + os.pathsep + os.environ["PATH"]))
                events = root / "events"
                if not shipped:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(events.exists(), "nothing may run without the shipped archive")
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                archive, build, configured = events.read_text(encoding="utf-8").splitlines()
                self.assertEqual(archive, "shipped archive")
                self.assertRegex(build, r"^jobs=3 flags=.*-fstack-protector-strong")
                self.assertIn("-DYUME_STATIC_OPENSSL=ON", configured)

    def test_installed_documentation_keeps_authoritative_links(self) -> None:
        for document in (
                "CONTRIBUTING.md", "docs/ABI.md", "docs/WHY_YUME.md",
                "docs/protocol/YTP_1.md", "docs/IMPLEMENTATION_STATUS.md"):
            self.assertTrue((ROOT / document).is_file(), document)

        documentation_map = (ROOT / "docs/README.md").read_text(
            encoding="utf-8")
        self.assertIn("ABI.md", documentation_map)
        self.assertIn("WHY_YUME.md", documentation_map)
        self.assertIn("protocol/YTP_1.md", documentation_map)
        self.assertIn("IMPLEMENTATION_STATUS.md", documentation_map)
        self.assertRegex(documentation_map, r"\]\(development/CHECKS\.md\)")

    def test_website_documentation_uses_one_sync_path(self) -> None:
        sync_script = (ROOT / "scripts/sync_website_docs.sh").read_text(
            encoding="utf-8")
        for workflow_name in ("ci.yml", "pages.yml"):
            workflow = (ROOT / ".github/workflows" / workflow_name).read_text(
                encoding="utf-8")
            self.assertIn("bash scripts/sync_website_docs.sh", workflow)
            self.assertNotIn("sync_website_docs.sh --check", workflow)

        pages_workflow = (ROOT / ".github/workflows/pages.yml").read_text(
            encoding="utf-8")
        self.assertIn('"CONTRIBUTING.md"', pages_workflow)
        self.assertIn('"scripts/sync_website_docs.sh"', pages_workflow)

        self.assertIn('scripts/yume_docs.py" website --all-languages', sync_script)
        import yume_doc_spec
        import yume_doc_web
        documents = yume_doc_spec.load_all()
        published = {doc.markdown: yume_doc_web.route(doc) for doc in documents if doc.web}
        self.assertEqual(published["docs/protocol/YTP_1.md"], "/docs/protocol/YTP_1/")
        self.assertEqual(published["docs/release/CHANGELOG.md"], "/docs/release/CHANGELOG/")
        self.assertEqual(published["CONTRIBUTING.md"], "/docs/CONTRIBUTING/")
        self.assertNotIn("docs/development/CHECKS.md", published)

        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("website/docs/**/*.md", gitignore)

    def test_source_map_names_every_top_level_source_directory(self) -> None:
        source_map = (ROOT / "docs/SOURCE_MAP.md").read_text(encoding="utf-8")
        source_directories = sorted(
            path.name for path in (ROOT / "src").iterdir() if path.is_dir()
        )
        for directory in source_directories:
            self.assertIn(
                f"`{directory}/",
                source_map,
                f"docs/SOURCE_MAP.md does not name src/{directory}/",
            )

    def test_native_openssl_runtime_contract_is_fail_closed(self) -> None:
        cmake = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertRegex(
            cmake,
            r'option\(YUME_STATIC_OPENSSL[\s\S]*?runtime libssl dependency"'
            r'\s+ON\)',
        )
        self.assertIn("SSL_OP_YUME_CHROME_CLIENT_HELLO", cmake)
        self.assertIn("SSL_CTRL_YUME_CHROME_CLIENT_HELLO", cmake)
        self.assertIn("Stock libssl is not accepted for native TLS", cmake)
        self.assertRegex(
            cmake,
            r'if\(YUME_BUILD_NATIVE_PROVIDERS\)'
            r'\s+include\(CheckCXXSourceCompiles\)',
        )

        package_script = (ROOT / "scripts/package_linux_release.py").read_text(
            encoding="utf-8")
        self.assertIn('"native_chrome_client_hello": True', package_script)
        self.assertIn('"patched_openssl_embedded": True', package_script)
        self.assertIn('"transport": "YTP/1"', package_script)
        self.assertNotIn('"argon2": True', package_script)

    def test_dependency_revision_must_be_immutable(self) -> None:
        document = json.loads(DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        document["dependencies"]["basefwx"]["revision"] = "main"
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_json(pathlib.Path(temporary), "dependencies.json", document)
            with self.assertRaises(DependencyError):
                load_dependencies(path)

    def test_dependency_patch_metadata_is_complete_and_typed(self) -> None:
        original = json.loads(DEFAULT_MANIFEST.read_text(encoding="utf-8"))
        invalid_documents = []

        missing_license = copy.deepcopy(original)
        del missing_license["dependencies"]["openssl"]["patch_license"]
        invalid_documents.append(missing_license)

        orphan_license = copy.deepcopy(original)
        del orphan_license["dependencies"]["openssl"]["patch_series"]
        invalid_documents.append(orphan_license)

        invalid_source_version = copy.deepcopy(original)
        invalid_source_version["dependencies"]["openssl"]["source_version"] = "main"
        invalid_documents.append(invalid_source_version)

        invalid_patch_license = copy.deepcopy(original)
        invalid_patch_license["dependencies"]["openssl"]["patch_license"] = (
            "Apache-2.0 AND AGPL-3.0-or-later"
        )
        invalid_documents.append(invalid_patch_license)

        with tempfile.TemporaryDirectory() as temporary:
            directory = pathlib.Path(temporary)
            for index, document in enumerate(invalid_documents):
                path = self.write_json(
                    directory, f"dependencies-{index}.json", document
                )
                with self.subTest(index=index), self.assertRaises(DependencyError):
                    load_dependencies(path)

    def test_profile_fixture_cannot_escape_repository(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        document["profiles"][0]["fixture"] = "../private-profile"
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_json(pathlib.Path(temporary), "profiles.json", document)
            with self.assertRaises(ProfileError):
                generate(path)

    def test_profile_ids_and_aliases_are_unique(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        duplicate = copy.deepcopy(document["profiles"][0])
        duplicate["id"] = "second-profile-v1"
        document["profiles"].append(duplicate)
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_json(pathlib.Path(temporary), "profiles.json", document)
            with self.assertRaises(ProfileError):
                generate(path)

    def test_active_profile_must_be_registered(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        document["active_profile"] = "missing-profile-v1"
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_json(pathlib.Path(temporary), "profiles.json", document)
            with self.assertRaises(ProfileError):
                generate(path)

    def test_active_profile_must_match_evidence_profile(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_json(pathlib.Path(temporary), "profiles.json", document)
            with self.assertRaises(ProfileError):
                generate(path, evidence_profile_id="different-profile-v1")

    def test_current_carrier_geometry_is_exact(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        fixture = ROOT / document["profiles"][0]["fixture"]
        profile_path = fixture / document["profiles"][0]["artifacts"]["http2_profile"]
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        self.assertEqual(profile["priming_get"]["stream_id"], 1)
        self.assertEqual([asset["stream_id"] for asset in profile["asset_sequence"]],
                         [3, 5])
        self.assertEqual(profile["extended_connect"]["stream_id"], 7)

    def test_unsupported_carrier_geometry_is_rejected(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        fixture = ROOT / document["profiles"][0]["fixture"]
        profile_path = fixture / document["profiles"][0]["artifacts"]["http2_profile"]
        profile = json.loads(profile_path.read_text(encoding="utf-8"))
        profile["asset_sequence"][1]["stream_id"] = 9
        with self.assertRaises(ProfileError):
            carrier_sections(profile, document["profiles"][0]["id"])

    def test_cover_server_order_must_reproduce_the_captured_choice(self) -> None:
        # The captured server chose 0x1302 from Chrome's offer, which lists
        # 0x1301 first, so the client's order or another order is refused.
        broken = [("tls13_cipher_suites", ["0x1301", "0x1302", "0x1303"]),
                  ("tls13_cipher_suites", ["0x1303", "0x1302"]),
                  ("tls13_cipher_suites", ["0x1304"]),
                  ("tls13_cipher_suites", ["0x1302", "0xc02b"]),
                  ("tls12_cipher_list", "HIGH rm"),
                  ("tls12_cipher_list", None)]
        for key, value in broken:
            document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
            section = document["profiles"][0]["cover_server_tls"]
            if value is None:
                del section[key]
            else:
                section[key] = value
            with tempfile.TemporaryDirectory() as temporary:
                path = self.write_json(pathlib.Path(temporary), "profiles.json", document)
                with self.subTest(key=key, value=value), self.assertRaises(ProfileError):
                    generate(path)

    def test_profile_artifact_cannot_escape_fixture(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        document["profiles"][0]["artifacts"]["http2_profile"] = "../manifest.json"
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_json(pathlib.Path(temporary), "profiles.json", document)
            with self.assertRaises(ProfileError):
                generate(path)

    def test_tls_candidates_must_be_unique(self) -> None:
        document = json.loads(DEFAULT_REGISTRY.read_text(encoding="utf-8"))
        candidates = document["profiles"][0]["artifacts"]["tls_wire_candidates"]
        candidates.append(candidates[0])
        with tempfile.TemporaryDirectory() as temporary:
            path = self.write_json(pathlib.Path(temporary), "profiles.json", document)
            with self.assertRaises(ProfileError):
                generate(path)

    def test_vendored_json_matches_its_recorded_upstream_hashes(self) -> None:
        """Vendored nlohmann files are verbatim upstream release assets.

        third_party/nlohmann_json/PROVENANCE.md records the release URL and
        sha256 of each file. Pinning them here means a local edit to a
        25,000-line amalgamation cannot pass quietly: updating is a
        re-download plus a hash update, and anything else fails. A deviation
        that ever becomes unavoidable belongs in a named patch applied on top
        of the pristine asset, the way patches/openssl/series does.
        """
        vendor = ROOT / "third_party" / "nlohmann_json"
        provenance = vendor / "PROVENANCE.md"
        self.assertTrue(provenance.is_file(), "vendored nlohmann provenance is missing")
        recorded = dict(
            re.findall(
                r"^(\S+\.hpp)\s+sha256\s+([0-9a-f]{64})$",
                provenance.read_text(encoding="utf-8"),
                re.MULTILINE,
            )
        )
        self.assertEqual(
            sorted(recorded),
            ["json.hpp", "json_fwd.hpp"],
            "PROVENANCE.md must record a sha256 for each vendored header",
        )
        for name, digest in sorted(recorded.items()):
            path = vendor / "nlohmann" / name
            self.assertTrue(path.is_file(), f"vendored {name} is missing")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(
                actual,
                digest,
                f"{path.relative_to(ROOT)} does not match the upstream asset "
                f"recorded in PROVENANCE.md. Re-download it rather than "
                f"editing it, then update the hash.",
            )

    def test_vendored_json_tree_supplies_every_included_header(self) -> None:
        """The bundled nlohmann tree must satisfy every <nlohmann/...> include.

        third_party/nlohmann_json comes first on the include path, so any
        header it does not provide silently falls through to whatever the
        build host has installed. That mixes two versions of one library in a
        single translation unit: the bundled json.hpp declared basic_json and
        json_pointer one way while a distribution json_fwd.hpp declared them
        another, and every CI build lane failed inside the vendored header
        while developer machines whose distribution version happened to match
        built fine.
        """
        bundled = ROOT / "third_party" / "nlohmann_json" / "nlohmann"
        self.assertTrue(bundled.is_dir(), "vendored nlohmann tree is missing")
        pattern = re.compile(r"#\s*include\s*<(nlohmann/[^>]+)>")
        missing: dict[str, list[str]] = {}
        for source in list(ROOT.glob("src/**/*.[ch]pp")) + list(
            ROOT.glob("include/**/*.h*")
        ):
            for header in pattern.findall(source.read_text(encoding="utf-8", errors="ignore")):
                name = header.split("/", 1)[1]
                if not (bundled / name).is_file():
                    missing.setdefault(header, []).append(
                        str(source.relative_to(ROOT))
                    )
        self.assertEqual(
            missing,
            {},
            "these <nlohmann/...> includes are not provided by the vendored "
            "tree and resolve to whatever the host has installed: "
            + "; ".join(
                f"{header} (from {', '.join(sorted(users))})"
                for header, users in sorted(missing.items())
            ),
        )

        # The same rule one level down. Vendoring a header that itself pulls a
        # header the tree does not carry moves the fall-through rather than
        # closing it: the first attempt at this vendored the multi-header
        # json_fwd.hpp, which includes nlohmann/detail/abi_macros.hpp, and CI
        # went from a template-mismatch error to a missing-file error.
        # Commented includes are how the amalgamation records its provenance
        # and do not count.
        live = re.compile(r"^\s*#\s*include\s*<(nlohmann/[^>]+)>", re.MULTILINE)
        unsatisfied: dict[str, list[str]] = {}
        for vendored in sorted(bundled.rglob("*.hpp")):
            text = vendored.read_text(encoding="utf-8", errors="ignore")
            for header in live.findall(text):
                name = header.split("/", 1)[1]
                if not (bundled / name).is_file():
                    unsatisfied.setdefault(header, []).append(vendored.name)
        self.assertEqual(
            unsatisfied,
            {},
            "vendored nlohmann headers include headers the vendored tree does "
            "not provide, so they resolve against the host: "
            + "; ".join(
                f"{header} (from {', '.join(sorted(users))})"
                for header, users in sorted(unsatisfied.items())
            ),
        )

    def test_source_archive_rejects_private_and_malformed_paths(self) -> None:
        prefix = "yume-0.3.0~dev1"
        rejected = rejected_paths([
            f"{prefix}/README.md",
            f"{prefix}/docs/AGENTS.md",
            f"{prefix}/docs/_site/manual.txt",
            f"{prefix}/AGENTS.md",
            f"{prefix}/opencode.json",
            f"{prefix}/nested/.agents/task.md",
            f"{prefix}/.pytest_cache/CACHEDIR.TAG",
            f"{prefix}/yume-bench-results/run/report.json",
            f"{prefix}/.private/handoff.md",
            f"{prefix}/.secrets/token",
            f"{prefix}/nested/.secrets/credential",
            f"{prefix}/website/_site/index.html",
            f"{prefix}/docs/.DS_Store",
            f"{prefix}/../outside",
            "unexpected-root/file",
        ], prefix)
        self.assertEqual(rejected, [
            f"{prefix}/AGENTS.md",
            f"{prefix}/opencode.json",
            f"{prefix}/nested/.agents/task.md",
            f"{prefix}/.pytest_cache/CACHEDIR.TAG",
            f"{prefix}/yume-bench-results/run/report.json",
            f"{prefix}/.private/handoff.md",
            f"{prefix}/.secrets/token",
            f"{prefix}/nested/.secrets/credential",
            f"{prefix}/website/_site/index.html",
            f"{prefix}/docs/.DS_Store",
            f"{prefix}/../outside",
            "unexpected-root/file",
        ])

    def test_source_archive_rejects_every_owner_example(self) -> None:
        prefix = "yume-0.3.0~dev1"
        names = [f"{prefix}/{path}" for path in excluded_examples()]
        self.assertEqual(rejected_paths(names, prefix), names)
        self.assertIn("website/_includes/diagrams/file", excluded_examples())

    def test_orig_archive_creation_excludes_secret_roots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "repo"
            self.make_source_archive_fixture(root)
            names = self.create_source_archive(root)
            self.assertIn("yume-0.3.0~dev1/CONTRIBUTING.md", names)
            self.assert_source_archive_boundary(names)

    def test_git_orig_archive_applies_explicit_public_path_filter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "repo"
            self.make_source_archive_fixture(root)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(
                ["git", "add", "README.md", "scripts", "src"],
                cwd=root, check=True)
            subprocess.run(
                ["git", "add", "-f", "AGENTS.md", "AI_NOTES.md",
                 "opencode.json", ".agents", ".pytest_cache",
                 "nested/.secrets", "website/_site", ".DS_Store"],
                cwd=root, check=True)
            developer_excludes = root / "developer-global-ignore"
            developer_excludes.write_text(
                "CONTRIBUTING.md\n", encoding="utf-8")
            subprocess.run(
                ["git", "config", "core.excludesFile",
                 str(developer_excludes)], cwd=root, check=True)
            names = self.create_source_archive(root)
            # Intentional non-ignored untracked public files remain part of
            # the live candidate, while even tracked local overlays do not.
            self.assertIn("yume-0.3.0~dev1/CONTRIBUTING.md", names)
            self.assert_source_archive_boundary(names)

    def test_orig_archive_creation_invokes_validator_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "repo"
            self.make_source_archive_fixture(root)
            (root / "scripts/check_source_archive_listing.py").write_text(
                "raise SystemExit(9)\n", encoding="utf-8")
            environment = dict(os.environ)
            environment["SOURCE_DATE_EPOCH"] = "0"
            result = subprocess.run(
                ["bash", str(root / "scripts/make_debian_orig.sh")],
                check=False, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=environment)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(
                (root.parent / "yume_0.3.0~dev1.orig.tar.xz").exists())

    def test_orig_openssl_archive_ships_only_the_pinned_release(self) -> None:
        helper = (ROOT / "scripts/ensure-openssl.sh").read_text(encoding="utf-8")
        version = re.search(r'^YUME_OPENSSL_SOURCE_VERSION="([^"]+)"$', helper, re.M).group(1)
        release = b"release archive"
        pinned, replaced = re.subn(
            r'^YUME_OPENSSL_SOURCE_SHA256="[^"]+"$',
            f'YUME_OPENSSL_SOURCE_SHA256="{hashlib.sha256(release).hexdigest()}"', helper, flags=re.M)
        self.assertEqual(replaced, 1)
        for content in (release, b"another archive"):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary) / "repo"
                self.make_source_archive_fixture(root)
                (root / "scripts/ensure-openssl.sh").write_text(pinned, encoding="utf-8")
                cache = root.parent / "cache/downloads"
                cache.mkdir(parents=True)
                (cache / f"openssl-{version}.tar.gz").write_bytes(content)
                result = subprocess.run(
                    ["bash", str(root / "scripts/make_debian_orig.sh"), "--openssl"],
                    capture_output=True, text=True, check=False, timeout=30,
                    env=dict(os.environ, SOURCE_DATE_EPOCH="0", YUME_CACHE_ROOT=str(cache.parent)))
                archive = root.parent / "yume_0.3.0~dev1.orig-openssl.tar.gz"
                if content != release:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("does not match its pinned checksum", result.stderr)
                    self.assertFalse(archive.exists())
                    continue
                self.assertEqual(result.returncode, 0, result.stderr)
                with tarfile.open(archive, "r:gz") as handle:
                    self.assertEqual(handle.getnames(), [f"openssl/openssl-{version}.tar.gz"])
                    self.assertEqual(handle.extractfile(handle.getnames()[0]).read(), release)
                self.assertEqual(sorted(p.name for p in root.parent.iterdir()),
                                 ["cache", "repo", archive.name])

    def test_debian_orders_previews_before_the_release(self) -> None:
        for version, expected in (("0.3.0-dev1", "0.3.0~dev1"), ("0.3.0-rc1", "0.3.0~rc1"),
                                  ("0.3.0", "0.3.0")):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary) / "repo"
                self.make_source_archive_fixture(root)
                (root / "src/common/version.hpp").write_text(
                    f'inline constexpr char kVersion[] = "{version}";\n', encoding="utf-8")
                names = self.create_source_archive(root)
                self.assertIn(f"yume-{expected}/README.md", names)

    def test_orig_archive_tmpdir_inside_repo_is_not_enumerated(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "repo"
            self.make_source_archive_fixture(root)
            # This validator runs while the maker's listing scratch file is
            # live. It fails the old implementation where TMPDIR caused that
            # file to exist inside the repository during validation.
            (root / "scripts/check_source_archive_listing.py").write_text(
                """import pathlib
root = pathlib.Path(__file__).resolve().parents[1]
raise SystemExit(97 if list(root.glob("tmp.*")) else 0)
""",
                encoding="utf-8")
            names = self.create_source_archive(
                root, {"TMPDIR": str(root)})
            prefix = "yume-0.3.0~dev1"
            self.assertFalse(any(
                pathlib.PurePosixPath(name).parts[0] == prefix and
                len(pathlib.PurePosixPath(name).parts) == 2 and
                pathlib.PurePosixPath(name).parts[1].startswith("tmp.")
                for name in names))
            self.assert_source_archive_boundary(names)

    def test_orig_archive_publication_refuses_directory_races(self) -> None:
        real_ln = shutil.which("ln")
        self.assertIsNotNone(real_ln)
        for mode in ("directory", "symlink"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                parent = pathlib.Path(temporary)
                root = parent / "repo"
                self.make_source_archive_fixture(root)
                tool_bin = parent / "tool-bin"
                tool_bin.mkdir()
                wrapper = tool_bin / "ln"
                wrapper.write_text(
                    """#!/usr/bin/env bash
set -euo pipefail
destination="${@: -1}"
if [[ "${YUME_TEST_LN_RACE:?}" == directory ]]; then
  mkdir -- "${destination}"
else
  mkdir -- "${destination}.target"
  "${REAL_LN:?}" -s -- "${destination}.target" "${destination}"
fi
exec "${REAL_LN}" "$@"
""",
                    encoding="utf-8")
                wrapper.chmod(0o755)
                environment = dict(os.environ)
                environment["PATH"] = (
                    str(tool_bin) + os.pathsep + environment["PATH"])
                environment["REAL_LN"] = str(real_ln)
                environment["SOURCE_DATE_EPOCH"] = "0"
                environment["YUME_TEST_LN_RACE"] = mode
                result = subprocess.run(
                    ["bash", str(root / "scripts/make_debian_orig.sh")],
                    check=False, text=True, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, env=environment)
                self.assertNotEqual(result.returncode, 0)
                archive = parent / "yume_0.3.0~dev1.orig.tar.xz"
                if mode == "directory":
                    self.assertTrue(archive.is_dir())
                else:
                    self.assertTrue(archive.is_symlink())
                self.assertEqual(list(archive.iterdir()), [])

    def test_debian_files_exclude_what_the_archive_owner_excludes(self) -> None:
        # debian/ is the packaging itself, never part of upstream's tarball,
        # so neither Debian tool is asked to drop it.
        examples = [path for path in excluded_examples()
                    if not path.startswith("debian/")]

        # Files-Excluded globs match whole paths, and `*` crosses `/`, as
        # mk-origtargz applies them. Dropping a directory drops its files.
        copyright_text = (ROOT / "debian/copyright").read_text(encoding="utf-8")
        block = copyright_text.split("Files-Excluded:\n", 1)[1].split("\n\n", 1)[0]
        patterns = [line.strip() for line in block.splitlines() if line.strip()]
        for path in examples:
            with self.subTest(files_excluded=path):
                parts = path.split("/")
                prefixes = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
                self.assertTrue(
                    any(fnmatch.fnmatchcase(prefix, pattern)
                        for prefix in prefixes for pattern in patterns),
                    f"debian/copyright Files-Excluded misses {path}")

        options = (ROOT / "debian/source/options").read_text(encoding="utf-8")
        match = re.fullmatch(r"extend-diff-ignore = (.+)\n", options)
        self.assertIsNotNone(match)
        ignore = re.compile(match.group(1))
        for path in examples:
            with self.subTest(extend_diff_ignore=path):
                self.assertIsNotNone(
                    ignore.search(path),
                    f"debian/source/options extend-diff-ignore misses {path}")
        # Generated website copies are rebuilt, so their diff is ignored too.
        self.assertIsNotNone(ignore.search("website/docs/QUICKSTART.md"))

if __name__ == "__main__":
    unittest.main()
