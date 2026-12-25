/*
 * YUME - Yume Universal Multiprotocol Engine
 * Copyright (C) 2026  FixCraft Inc.
 * Licensed under the GNU Affero General Public License v3.0 or later.
 */

#include "setup/changes.hpp"

#include <string>
#include <system_error>

#include <unistd.h>

#include "setup/actions.hpp"

namespace yume::setup {

namespace fs = std::filesystem;

void Changes::directory(const fs::path& path, const Owner& owner) {
    if (directory_at(path)) return;
    directory(path.parent_path(), owner);
    make_private_directory(path);
    record(path, owner, true);
}

void Changes::create(const fs::path& path,
                     std::span<const std::uint8_t> contents,
                     const Owner& owner) {
    directory(path.parent_path(), owner);
    write_new_file(path, contents);
    record(path, owner);
}

void Changes::copy(const fs::path& source, const fs::path& path,
                   const Owner& owner) {
    directory(path.parent_path(), owner);
    copy_private_file(source, path);
    record(path, owner);
}

void Changes::replace(const fs::path& path, std::string_view contents,
                      const Owner& owner) {
    directory(path.parent_path(), owner);
    auto temporary = replacement_path(path);
    write_new_file(temporary, as_bytes(contents));
    try {
        replacements_.emplace_back(temporary, path);
    } catch (...) {
        remove_file(temporary);
        throw;
    }
    owners_.emplace_back(std::move(temporary), owner);
}

void Changes::commit() {
    if (running_as_root()) {
        for (const auto& [path, owner] : owners_) give_to(path, owner);
    }
    for (const auto& path : created_) fsync_directory(path.parent_path());
    for (const auto& [temporary, path] : replacements_) {
        try {
            rename_replace(temporary, path);
        } catch (const SetupError& error) {
            // Earlier replacements may already reference created files.
            if (!published_) throw;
            throw PartialCommitError("changes were partly published: " +
                                     std::string(error.what()));
        }
        published_ = true;
        try {
            fsync_directory(path.parent_path());
        } catch (const SetupError& error) {
            throw PartialCommitError(
                "changes were published, but directory durability was not "
                "confirmed: " +
                std::string(error.what()));
        }
    }
    replacements_.clear();
    created_.clear();
    owners_.clear();
}

void Changes::rollback() noexcept {
    for (const auto& [temporary, path] : replacements_) remove_file(temporary);
    if (!published_) {
        for (auto it = created_.rbegin(); it != created_.rend(); ++it) {
            std::error_code ignored;
            if (directory_at(*it) && !fs::is_symlink(*it, ignored)) {
                static_cast<void>(::rmdir(it->c_str()));
            } else {
                remove_file(*it);
            }
        }
    }
    replacements_.clear();
    created_.clear();
    owners_.clear();
    published_ = false;
}

void Changes::record(const fs::path& path, const Owner& owner, bool directory) {
    // Until the path is retained, rollback() cannot see the new object.
    try {
        created_.push_back(path);
    } catch (...) {
        if (directory) {
            static_cast<void>(::rmdir(path.c_str()));
        } else {
            remove_file(path);
        }
        throw;
    }
    owners_.emplace_back(path, owner);
}

}  // namespace yume::setup
