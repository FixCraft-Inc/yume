/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "providers/cover_site.hpp"

#include <algorithm>
#include <cerrno>
#include <memory>
#include <new>
#include <optional>
#include <string>

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "fs/bounded_file.hpp"
#include "stealth/cover_profile.hpp"

namespace yume::providers {
namespace {

constexpr std::size_t kMaxPathBytes = 4096U;
constexpr std::size_t kMaxRoutes = 4096U;
constexpr std::size_t kMaxFileBytes = 16U * 1024U * 1024U;
constexpr std::size_t kMaxTotalBytes = 256U * 1024U * 1024U;
constexpr std::size_t kMaxHeaderBytes = 16U * 1024U;
constexpr std::string_view kNotFoundContentType = "text/html";
constexpr CoverResponse kMethodNotAllowed{
    405,
    {{{"content-type", "text/plain; charset=utf-8"},
      {"cache-control", "public, max-age=60"},
      {"content-length", "19"}}},
    "Method Not Allowed\n"};
constexpr std::size_t kMethodNotAllowedHeaderBytes = [] {
    std::size_t bytes = 0U;
    for (const auto& [name, value] : kMethodNotAllowed.headers)
        bytes += name.size() + value.size();
    return bytes;
}();

bool valid_limits(const CoverLimits& limits) noexcept {
    return limits.max_routes > 0U && limits.max_routes <= kMaxRoutes &&
           limits.max_file_bytes > 0U && limits.max_file_bytes <= kMaxFileBytes &&
           limits.max_total_bytes > 0U && limits.max_total_bytes <= kMaxTotalBytes &&
           limits.max_path_bytes > 0U && limits.max_path_bytes <= kMaxPathBytes &&
           limits.max_header_bytes > 0U && limits.max_header_bytes <= kMaxHeaderBytes;
}

int hex_value(char value) noexcept {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

bool path_character(char value) noexcept {
    return (value >= 'a' && value <= 'z') ||
           (value >= 'A' && value <= 'Z') ||
           (value >= '0' && value <= '9') ||
           std::string_view("-._~!$&'()*+,;=:@/").find(value) !=
               std::string_view::npos;
}

// Decode one origin-form ASCII path, reject ambiguous separators and dot
// components, and validate (but do not retain) the query. No decoded text is
// ever used as a filesystem path; it selects only a preloaded route.
std::optional<std::string_view> normalize_target(
    std::string_view target, std::size_t maximum,
    std::array<char, kMaxPathBytes>& buffer) noexcept {
    if (target.empty() || target.size() > maximum || target.front() != '/') {
        return std::nullopt;
    }
    const auto query = target.find('?');
    const auto path = target.substr(0U, query);
    std::size_t count = 0U;
    for (std::size_t index = 0U; index < target.size(); ++index) {
        char value = target[index];
        const bool in_path = index < path.size();
        if (value == '%') {
            if (index + 2U >= target.size()) return std::nullopt;
            const int high = hex_value(target[index + 1U]);
            const int low = hex_value(target[index + 2U]);
            if (high < 0 || low < 0) return std::nullopt;
            value = static_cast<char>((high << 4U) | low);
            index += 2U;
            // Encoded slash could otherwise create new path components.
            if (in_path && (index >= path.size() || value == '/')) {
                return std::nullopt;
            }
            if (!in_path) continue;
        } else if (!in_path && value == '?') {
            continue;
        }
        if (!path_character(value)) return std::nullopt;
        if (in_path) buffer[count++] = value;
    }
    const std::string_view normalized(buffer.data(), count);
    if (normalized.find("//") != std::string_view::npos) return std::nullopt;
    std::size_t component = 1U;
    while (component < count) {
        const auto separator = normalized.find('/', component);
        const auto part = normalized.substr(
            component, separator == std::string_view::npos
                           ? count - component : separator - component);
        if (part == "." || part == "..") return std::nullopt;
        if (separator == std::string_view::npos) break;
        component = separator + 1U;
    }
    return normalized;
}

bool valid_content_type(std::string_view type, std::size_t maximum) noexcept {
    const auto slash = type.find('/');
    if (type.empty() || type.size() > maximum || slash == std::string_view::npos ||
        slash == 0U || slash + 1U == type.size() || type.front() == ' ' ||
        type.back() == ' ') {
        return false;
    }
    return std::all_of(type.begin(), type.end(), [](unsigned char value) {
        return value >= 0x20U && value <= 0x7eU;
    });
}

std::string_view content_type(const std::filesystem::path& file) {
    const auto extension = file.extension().string();
    if (extension == ".html" || extension == ".htm") return "text/html; charset=utf-8";
    if (extension == ".css") return "text/css; charset=utf-8";
    if (extension == ".js") return "text/javascript; charset=utf-8";
    if (extension == ".json") return "application/json";
    if (extension == ".txt") return "text/plain; charset=utf-8";
    if (extension == ".svg") return "image/svg+xml";
    if (extension == ".png") return "image/png";
    if (extension == ".jpg" || extension == ".jpeg") return "image/jpeg";
    if (extension == ".webp") return "image/webp";
    if (extension == ".gif") return "image/gif";
    if (extension == ".ico") return "image/x-icon";
    if (extension == ".woff2") return "font/woff2";
    return "application/octet-stream";
}

struct DirectoryCloser final {
    void operator()(DIR* directory) const noexcept {
        static_cast<void>(::closedir(directory));
    }
};
using Directory = std::unique_ptr<DIR, DirectoryCloser>;

// The directory name below parent, never through a link, or null.
Directory open_directory(int parent, const char* name) noexcept {
    const int descriptor =
        ::openat(parent, name,
                 O_RDONLY | O_NONBLOCK | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (descriptor < 0) return nullptr;
    Directory directory(::fdopendir(descriptor));
    if (!directory) static_cast<void>(::close(descriptor));
    return directory;
}

engine::Status unreadable_directory() {
    return engine::Status::diagnostic(engine::StatusCode::InvalidArgument,
                                      "a cover site directory cannot be read");
}

// One directory of the walk and its path below the site's root.
struct DirectoryLevel final {
    Directory directory;
    std::filesystem::path path;
};

}  // namespace

engine::Result<std::shared_ptr<const CoverSite>> CoverSite::load_directory(
    const std::filesystem::path& root, CoverLimits limits) noexcept {
    using engine::Status;
    using engine::StatusCode;
    using SiteResult = engine::Result<std::shared_ptr<const CoverSite>>;
    try {
        // FileRoot validates every root component before enumeration as well
        // as when reading the selected files. Concurrent mutation may fail or
        // change the snapshot; it cannot authorize a symlink content read.
        const auto pinned = runtime::FileRoot::open(root);
        if (!valid_limits(limits) || !pinned)
            return SiteResult(Status(StatusCode::InvalidArgument, "cover site root or limits are invalid"));
        std::vector<CoverFile> routes;
        std::size_t entries = 0U;
        std::size_t path_bytes = 0U;
        // The standard directory iterators end the process when an allocation
        // fails inside them, so the walk reads the pinned directories itself.
        std::vector<DirectoryLevel> levels;
        levels.push_back(
            {open_directory(pinned->native_descriptor(), "."), {}});
        while (!levels.empty()) {
            DIR* const directory = levels.back().directory.get();
            if (directory == nullptr) return SiteResult(unreadable_directory());
            errno = 0;
            const dirent* const entry = ::readdir(directory);
            if (entry == nullptr) {
                if (errno != 0) return SiteResult(unreadable_directory());
                levels.pop_back();
                continue;
            }
            const std::string filename = entry->d_name;
            if (filename == "." || filename == "..") continue;
            if (++entries > limits.max_routes)
                return SiteResult(Status(StatusCode::ResourceExhausted,
                                         "cover site has more than " +
                                             std::to_string(limits.max_routes) +
                                             " files and directories"));
            const auto relative = levels.back().path / filename;
            const auto path = "/" + relative.generic_string();
            if (levels.size() > kMaxCoverDirectoryLevels)
                return SiteResult(Status(
                    StatusCode::ResourceExhausted,
                    "cover site directories are nested too deeply at " + path));
            struct stat status{};
            if (::fstatat(::dirfd(directory), filename.c_str(), &status,
                          AT_SYMLINK_NOFOLLOW) != 0)
                return SiteResult(unreadable_directory());
            if (filename.front() == '.' ||
                (!S_ISDIR(status.st_mode) && !S_ISREG(status.st_mode)))
                return SiteResult(Status(
                    StatusCode::InvalidArgument,
                    "cover site contains a hidden, linked or special entry: " +
                        path));
            if (path.size() > limits.max_path_bytes ||
                path.size() > limits.max_total_bytes - path_bytes)
                return SiteResult(Status(StatusCode::ResourceExhausted, "cover directory path limit exceeded"));
            path_bytes += path.size();
            if (S_ISDIR(status.st_mode)) {
                levels.push_back(
                    {open_directory(::dirfd(directory), filename.c_str()),
                     relative});
                continue;
            }
            routes.push_back({path, relative, std::string(content_type(relative))});
            if (filename == "index.html")
                routes.push_back({path.substr(0U, path.size() - filename.size()), relative,
                                  "text/html; charset=utf-8"});
            if (routes.size() > limits.max_routes)
                return SiteResult(
                    Status(StatusCode::ResourceExhausted,
                           "cover site has more than " +
                               std::to_string(limits.max_routes) +
                               " routes, counting each index.html twice"));
        }
        return load(root, routes, "404.html", limits);
    } catch (const std::bad_alloc&) {
        return SiteResult(Status(StatusCode::ResourceExhausted));
    } catch (...) {
        return SiteResult(Status(StatusCode::Internal));
    }
}

engine::Result<std::shared_ptr<const CoverSite>> CoverSite::load(
    const std::filesystem::path& root,
    const std::vector<CoverFile>& routes,
    const std::filesystem::path& not_found_file,
    CoverLimits limits) noexcept {
    using engine::Status;
    using engine::StatusCode;
    using SiteResult = engine::Result<std::shared_ptr<const CoverSite>>;
    try {
        if (!valid_limits(limits) || routes.empty() || not_found_file.empty()) {
            return SiteResult(Status(StatusCode::InvalidArgument,
                                     "cover site configuration is invalid"));
        }
        if (routes.size() > limits.max_routes) {
            return SiteResult(Status(StatusCode::ResourceExhausted,
                                     "cover site route limit exceeded"));
        }
        if (limits.max_header_bytes < kMethodNotAllowedHeaderBytes) {
            return SiteResult(Status(StatusCode::ResourceExhausted,
                                     "cover site header limit exceeded"));
        }
        auto site = std::shared_ptr<CoverSite>(new CoverSite(limits));
        std::array<char, kMaxPathBytes> normalized{};
        std::size_t route_bytes = 0U;
        for (const auto& route : routes) {
            const auto path = normalize_target(route.path, limits.max_path_bytes,
                                               normalized);
            if (!path || *path != route.path || route.relative_file.empty() ||
                !valid_content_type(route.content_type, limits.max_header_bytes)) {
                return SiteResult(Status(StatusCode::InvalidArgument,
                                         "cover site route is invalid"));
            }
            if (route.path.size() > limits.max_total_bytes - route_bytes) {
                return SiteResult(Status(StatusCode::ResourceExhausted,
                                         "cover site route storage limit exceeded"));
            }
            if (!site->routes_.try_emplace(route.path).second) {
                return SiteResult(Status(StatusCode::AlreadyExists,
                                         "cover site route is duplicated"));
            }
            route_bytes += route.path.size();
        }
        if (!site->routes_.contains("/")) {
            return SiteResult(Status(StatusCode::InvalidArgument,
                                     "cover site index route is missing"));
        }
        auto files = runtime::FileRoot::open(root);
        if (!files) {
            return SiteResult(Status(StatusCode::InvalidArgument,
                                     "cover site root cannot be opened"));
        }
        std::size_t retained = route_bytes;
        const auto read_representation = [&](const std::filesystem::path& file,
                                             std::string_view content_type,
                                             Representation& output) -> Status {
            const std::size_t fixed_bytes =
                std::string_view("content-type").size() +
                content_type.size() + std::string_view("cache-control").size() +
                std::string_view("public, max-age=60").size() +
                std::string_view("content-length").size();
            // Every representation has at least one content-length digit.
            if (fixed_bytes >= limits.max_header_bytes) {
                return Status(StatusCode::ResourceExhausted,
                              "cover site header limit exceeded");
            }
            if (fixed_bytes > limits.max_total_bytes - retained) {
                return Status(StatusCode::ResourceExhausted,
                              "cover site total limit exceeded");
            }
            const auto remaining = limits.max_total_bytes - retained - fixed_bytes;
            if (!files->read_text(file, std::min(limits.max_file_bytes, remaining),
                                  &output.body)) {
                return Status(StatusCode::InvalidArgument,
                              "cover site file is unreadable or exceeds its "
                              "size limit: /" +
                                  file.generic_string());
            }
            auto length = std::to_string(output.body.size());
            const std::size_t header_bytes = fixed_bytes + length.size();
            if (header_bytes > limits.max_header_bytes ||
                length.size() > remaining - output.body.size()) {
                return Status(StatusCode::ResourceExhausted,
                              "cover site response limit exceeded");
            }
            output.headers = {{{"content-type", std::string(content_type)},
                               {"cache-control", "public, max-age=60"},
                               {"content-length", std::move(length)}}};
            retained += header_bytes + output.body.size();
            return Status::success();
        };
        for (const auto& route : routes) {
            auto status = read_representation(route.relative_file, route.content_type,
                                               site->routes_.at(route.path));
            if (!status.ok()) return SiteResult(std::move(status));
        }
        auto status = read_representation(not_found_file, kNotFoundContentType,
                                          site->not_found_);
        if (!status.ok()) return SiteResult(std::move(status));
        return SiteResult(std::shared_ptr<const CoverSite>(std::move(site)));
    } catch (const std::bad_alloc&) {
        // Empty diagnostics keep the allocation-failure boundary nonallocating.
        return SiteResult(Status(StatusCode::ResourceExhausted));
    } catch (...) {
        return SiteResult(Status(StatusCode::Internal));
    }
}

CoverResponse CoverSite::respond(std::string_view method,
                                       std::string_view target) const noexcept {
    if (method != "GET" && method != "HEAD") return kMethodNotAllowed;
    const Representation* representation = &not_found_;
    int status = 404;
    std::array<char, kMaxPathBytes> buffer{};
    if (const auto path = normalize_target(target, limits_.max_path_bytes, buffer)) {
        if (const auto route = routes_.find(*path); route != routes_.end()) {
            representation = &route->second;
            status = 200;
        }
    }
    CoverResponse response{status, {},
                           method == "HEAD" ? std::string_view{} : representation->body};
    std::copy(representation->headers.begin(), representation->headers.end(),
              response.headers.begin());
    return response;
}

engine::Result<std::shared_ptr<const CoverSite>> load_profile_cover(
    const std::filesystem::path& root,
    const cover_profile::Profile& profile) noexcept {
    using engine::Status;
    using engine::StatusCode;
    using SiteResult = engine::Result<std::shared_ptr<const CoverSite>>;
    auto site = CoverSite::load_directory(root);
    if (!site.ok()) return site;
    try {
        for (const auto& asset : profile.assets) {
            if (site.value()->respond("GET", asset.path).status_code != 200) {
                return SiteResult(Status(
                    StatusCode::InvalidArgument,
                    "cover site lacks an asset the browser profile requests: " +
                        std::string(asset.path)));
            }
        }
    } catch (const std::bad_alloc&) {
        return SiteResult(Status(StatusCode::ResourceExhausted));
    } catch (...) {
        return SiteResult(Status(StatusCode::Internal));
    }
    return site;
}

}  // namespace yume::providers
