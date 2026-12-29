#!/usr/bin/env python3
# YUME - Yume Universal Multiprotocol Engine
# Copyright (C) 2026 FixCraft Inc.
# Licensed under the GNU Affero General Public License v3.0 or later.
"""The toolchain and linked libraries a release publishes for its programs.

The packager reads them from the CMake build directory and the finished
programs. The preflight reads the programs again and refuses a difference.
"""

from __future__ import annotations

import pathlib
import platform
import re
import subprocess

from yume_dependencies import DependencyError, load_dependencies


ROOT = pathlib.Path(__file__).resolve().parents[1]
PROGRAMS = ("yume", "yumed", "yume-setup", "yume-doctor")
# Every library a release program may load from the user's system.
LOADABLE_LIBRARIES = frozenset({
    "ld-linux-x86-64.so.2", "libbrotlicommon.so.1", "libbrotlidec.so.1",
    "libbrotlienc.so.1", "libc.so.6", "libgcc_s.so.1", "libm.so.6",
    "libnghttp2.so.14", "libstdc++.so.6", "libsystemd.so.0", "libz.so.1",
    "libzstd.so.1",
})
# Static archives a program may contain, with the pkg-config file naming their version.
EMBEDDED_ARCHIVES = {
    "libcrypto.a": ("openssl", "openssl.pc"),
    "libssl.a": ("openssl", "openssl.pc"),
    "libnghttp2.a": ("nghttp2", "libnghttp2.pc"),
}
TOOLCHAIN_KEYS = {"system", "cxx_compiler", "linker", "cmake"}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SystemExit(message)


def match_text(pattern: str, text: str, description: str) -> str:
    match = re.search(pattern, text, re.MULTILINE)
    require(match is not None, f"Cannot read the {description} of the release build")
    return match.group(1).strip()


def command_output(*command: str) -> str:
    return subprocess.run(command, check=True, text=True, capture_output=True, timeout=60).stdout


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def loaded_libraries(program: pathlib.Path) -> dict[str, object]:
    """The libraries a program loads and the oldest symbol versions it accepts."""
    dynamic = command_output("readelf", "-dW", str(program))
    libraries = sorted(set(re.findall(r"\(NEEDED\).*\[([^\]]+)\]", dynamic)))
    unknown = sorted(set(libraries) - LOADABLE_LIBRARIES)
    require(not unknown, f"{program.name} loads undeclared libraries: {', '.join(unknown)}")
    minimum: dict[str, str] = {}
    versions = command_output("readelf", "-VW", str(program))
    for family, version in re.findall(r"Name: (GLIBC|GLIBCXX|CXXABI|LIBSYSTEMD)_([0-9.]+)\b", versions):
        if family not in minimum or version_key(version) > version_key(minimum[family]):
            minimum[family] = version
    return {"loads": libraries, "minimum_versions": dict(sorted(minimum.items()))}


def embedded_archives(build_dir: pathlib.Path, program: str) -> list[pathlib.Path]:
    """The static archives from outside the build that a program links."""
    lines = (build_dir / "build.ninja").read_text(encoding="utf-8").splitlines()
    start = next((index for index, line in enumerate(lines)
                  if line.startswith(f"build bin/{program}: ")), None)
    require(start is not None, f"build.ninja does not link {program}")
    linked = next((line for line in lines[start + 1:start + 40]
                   if line.startswith("  LINK_LIBRARIES = ")), "")
    require(bool(linked), f"build.ninja names no link libraries for {program}")
    archives = [pathlib.Path(item) for item in linked.split() if item.endswith(".a")]
    return [path for path in archives
            if path.is_absolute() and not path.is_relative_to(build_dir.resolve())]


def embedded_libraries(build_dir: pathlib.Path, program: str) -> dict[str, str]:
    result = {}
    for archive in embedded_archives(build_dir, program):
        require(archive.name in EMBEDDED_ARCHIVES,
                f"{program} embeds an undeclared library: {archive.name}")
        name, metadata = EMBEDDED_ARCHIVES[archive.name]
        text = (archive.parent / "pkgconfig" / metadata).read_text(encoding="utf-8")
        result[name] = match_text(r"^Version:[ \t]*(\S+)$", text, f"{name} version")
    return dict(sorted(result.items()))


def toolchain(build_dir: pathlib.Path, cache: str) -> dict[str, str]:
    cmake = ".".join(match_text(rf"^CMAKE_CACHE_{part}_VERSION:INTERNAL=(\d+)$", cache, "CMake version")
                     for part in ("MAJOR", "MINOR", "PATCH"))
    text = (build_dir / "CMakeFiles" / cmake / "CMakeCXXCompiler.cmake").read_text(encoding="utf-8")
    name = match_text(r'^set\(CMAKE_CXX_COMPILER_ID "([^"]+)"\)', text, "compiler name")
    version = match_text(r'^set\(CMAKE_CXX_COMPILER_VERSION "([^"]+)"\)', text, "compiler version")
    linker = match_text(r'^set\(CMAKE_LINKER "([^"]+)"\)', text, "linker path")
    return {"cmake": cmake, "cxx_compiler": f"{name} {version}",
            "linker": command_output(linker, "--version").splitlines()[0],
            "system": platform.freedesktop_os_release()["PRETTY_NAME"]}


def header_libraries(cache: str) -> dict[str, str]:
    """Libraries that reach the programs through their headers alone."""
    boost = match_text(r"^Boost_DIR:PATH=(.+)$", cache, "Boost directory")
    require("YUME_USE_BUNDLED_NLOHMANN:BOOL=ON" in cache.splitlines(),
            "A release must use the bundled nlohmann_json headers")
    json_header = (ROOT / "third_party/nlohmann_json/nlohmann/json.hpp").read_text(encoding="utf-8")
    return {
        "boost": match_text(r"set\(PACKAGE_VERSION \"?([0-9.]+)\"?\)",
                            (pathlib.Path(boost) / "BoostConfigVersion.cmake").read_text(encoding="utf-8"),
                            "Boost version"),
        "nlohmann_json": ".".join(
            match_text(rf"^#define NLOHMANN_JSON_VERSION_{part} (\d+)", json_header, "nlohmann_json version")
            for part in ("MAJOR", "MINOR", "PATCH")),
    }


def collect(build_dir: pathlib.Path, programs: dict[str, pathlib.Path]) -> dict[str, object]:
    """Describe the build that made the programs, given by their release names."""
    require(set(programs) == set(PROGRAMS), "The build description needs every release program")
    try:
        cache = (build_dir / "CMakeCache.txt").read_text(encoding="utf-8")
        result = {
            "toolchain": toolchain(build_dir, cache),
            "header_libraries": header_libraries(cache),
            "programs": {name: {**loaded_libraries(path), "embeds": embedded_libraries(build_dir, name)}
                         for name, path in sorted(programs.items())},
        }
    except (OSError, UnicodeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Cannot describe the release build: {error}") from error
    validate(result, programs)
    return result


def validate(build: object, programs: dict[str, pathlib.Path]) -> None:
    """Check a published build description against the programs beside it."""
    require(isinstance(build, dict) and set(build) == {"toolchain", "header_libraries", "programs"},
            "Bundle build description is missing or incomplete")
    for section, keys in (("toolchain", TOOLCHAIN_KEYS), ("header_libraries", {"boost", "nlohmann_json"})):
        values = build[section]
        require(isinstance(values, dict) and set(values) == keys and
                all(isinstance(value, str) and value for value in values.values()),
                f"Bundle build description has an incomplete {section} section")
    described = build["programs"]
    require(isinstance(described, dict) and set(described) == set(PROGRAMS) == set(programs),
            "Bundle build description does not cover every release program")
    try:
        openssl = load_dependencies()["openssl"]["source_version"]
    except (DependencyError, KeyError) as error:
        raise SystemExit(f"Invalid OpenSSL dependency metadata: {error}") from error
    for name, path in programs.items():
        entry = described[name]
        require(isinstance(entry, dict) and set(entry) == {"loads", "minimum_versions", "embeds"},
                f"Bundle build description of {name} is incomplete")
        require({key: entry[key] for key in ("loads", "minimum_versions")} == loaded_libraries(path),
                f"Bundle build description of {name} differs from the program")
        embeds = entry["embeds"]
        require(isinstance(embeds, dict) and embeds.get("openssl") == openssl,
                f"{name} does not embed the pinned OpenSSL {openssl}")
        if name in ("yume", "yumed"):
            require(("nghttp2" in embeds) != ("libnghttp2.so.14" in entry["loads"]),
                    f"{name} must either embed or load nghttp2")
