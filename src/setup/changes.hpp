/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#pragma once

#include <cstdint>
#include <filesystem>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

#include "setup/files.hpp"

namespace yume::setup {

// Files a command creates and stores it replaces in an existing tree. New
// files are created exclusively and replacements are staged beside their
// targets, so nothing a daemon reads changes until commit(). Until then,
// rollback() removes everything created. Once a replacement is renamed, the
// published store may reference the created files, so a later failure keeps
// them and is reported as a PartialCommitError.
class Changes final {
public:
    Changes() = default;
    Changes(const Changes&) = delete;
    Changes& operator=(const Changes&) = delete;
    ~Changes() { rollback(); }

    // Creates path and its missing parents, each owner-only.
    void directory(const std::filesystem::path& path, const Owner& owner);
    void create(const std::filesystem::path& path,
                std::span<const std::uint8_t> contents, const Owner& owner);
    void copy(const std::filesystem::path& source,
              const std::filesystem::path& path, const Owner& owner);
    void replace(const std::filesystem::path& path, std::string_view contents,
                 const Owner& owner);

    // Gives every file its owner when running as root, flushes the created
    // files' directories, then renames the replacements in order.
    void commit();
    void rollback() noexcept;
    // Whether commit() renamed a replacement into place. It stays true after
    // a failed commit, so the caller keeps what the store now names.
    bool published() const noexcept { return published_; }

private:
    void record(const std::filesystem::path& path, const Owner& owner,
                bool directory = false);

    std::vector<std::filesystem::path> created_;
    std::vector<std::pair<std::filesystem::path, std::filesystem::path>>
        replacements_;
    std::vector<std::pair<std::filesystem::path, Owner>> owners_;
    bool published_{false};
};

}  // namespace yume::setup
