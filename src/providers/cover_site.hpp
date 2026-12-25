/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#pragma once

#include <array>
#include <cstddef>
#include <filesystem>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "engine/status.hpp"

namespace yume::cover_profile {
struct Profile;
}  // namespace yume::cover_profile

namespace yume::providers {

struct CoverFile final {
    std::string path;
    std::filesystem::path relative_file;
    std::string content_type;
};

struct CoverLimits final {
    std::size_t max_routes{256U};
    std::size_t max_file_bytes{1024U * 1024U};
    // Includes loaded bodies, route names and response header names/values.
    std::size_t max_total_bytes{16U * 1024U * 1024U};
    std::size_t max_path_bytes{4096U};
    // Header name/value bytes per response, including the fixed 405.
    std::size_t max_header_bytes{1024U};
};

// Levels of directories below a cover root, the root's own entries included.
inline constexpr int kMaxCoverDirectoryLevels = 16;

struct CoverResponse final {
    int status_code{404};
    std::array<std::pair<std::string_view, std::string_view>, 3U> headers;
    std::string_view body;
};

// A snapshot of an operator-supplied static website. Startup requires an index
// route and an explicit HTML not-found file; no synthetic site is available.
// Files are confined through runtime::FileRoot and no descriptor is retained.
// Requests perform no allocation, filesystem access or DNS resolution.
class CoverSite final {
public:
    static engine::Result<std::shared_ptr<const CoverSite>> load(
        const std::filesystem::path& root,
        const std::vector<CoverFile>& routes,
        const std::filesystem::path& not_found_file,
        CoverLimits limits = {}) noexcept;

    // Load an operator-owned tree with index.html at / and 404.html for misses.
    // Every regular file becomes an exact route; nested index.html also maps
    // to its directory URL. Hidden entries, links, special files, more than
    // kMaxCoverDirectoryLevels levels and the limits' entry and route counts
    // fail, naming the entry. FileRoot owns content reads; enumeration never
    // makes request-time filesystem access necessary.
    static engine::Result<std::shared_ptr<const CoverSite>> load_directory(
        const std::filesystem::path& root, CoverLimits limits = {}) noexcept;

    // Returned views remain valid while this immutable site is retained.
    // GET/HEAD select configured routes; invalid or missing targets receive the
    // configured not-found representation. Other methods receive the reference's
    // fixed 405 response before target lookup. HEAD omits only the body, retaining
    // the GET content-length. Queries do not select files. Admission precedes this
    // static-site boundary and is not decided here.
    CoverResponse respond(std::string_view method,
                             std::string_view target) const noexcept;

private:
    struct Representation final {
        std::array<std::pair<std::string, std::string>, 3U> headers;
        std::string body;
    };

    explicit CoverSite(CoverLimits limits) noexcept : limits_(limits) {}

    CoverLimits limits_;
    std::map<std::string, Representation, std::less<>> routes_;
    Representation not_found_;
};

// The cover site a server starts with: the tree at root, which must also
// serve every asset the browser profile requests. yumed's start, its
// --validate and yume-doctor all load a site through this, so they agree.
engine::Result<std::shared_ptr<const CoverSite>> load_profile_cover(
    const std::filesystem::path& root,
    const cover_profile::Profile& profile) noexcept;

}  // namespace yume::providers
