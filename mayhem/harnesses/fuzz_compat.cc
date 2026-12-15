// Compatibility database (vita3k/compat/src/compat.cpp). Vita3K downloads the database as a zip
// from GitHub and the "Last updated" page that says whether it changed; both are untrusted.
// Each input goes through the three entry points the GUI calls:
//   * parse_ver_resp(): the version page body;
//   * install_db(): the downloaded zip (miniz) — extracted into the cache directory, then
//     load_from_disk() parses app_compat_db.xml (pugixml) if the zip carried one;
//   * load_from_disk(): the cached app_compat_db.xml itself, here the raw input.
//
// Zip-slip oracle: install_db() writes each entry to `cache_path / m_filename` without checking
// the name, so an entry named `../x` or `/abs/x` is written outside the cache directory. ASan
// cannot see that, and the write would outlive the input. Before calling install_db() the harness
// replays upstream's loop read-only (same miniz calls, same order, same stop conditions) and
// aborts on the first entry upstream would actually reach and write outside `dir`. This reports
// the upstream bug as a defect; it does not filter or alter the input.
#include "common.h"

#include <miniz.h>

#include <compat/functions.h>
#include <compat/state.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <span>
#include <string>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

namespace {

// True when `p` (already lexically normal) is not strictly inside `base`.
bool escapes(const std::filesystem::path &base, const std::filesystem::path &p) {
    const auto b = base.lexically_normal();
    auto bi = b.begin(), pi = p.begin();
    for (; bi != b.end(); ++bi, ++pi) {
        if (bi->empty())
            continue; // trailing separator of `base`
        if (pi == p.end() || *bi != *pi)
            return true;
    }
    return false;
}

size_t discard(void *, mz_uint64, const void *, size_t n) { return n; }

// Mirrors install_db()'s loop without writing anything. Upstream stops at the first entry whose
// stat or extraction fails, so a later entry is only checked if every earlier one would have
// been extracted: its data decompresses (CRC-checked) and its parent directory exists (miniz
// never creates directories, and the scratch dir is empty at this point).
void check_zip_slip(const std::filesystem::path &dir, const uint8_t *data, size_t size) {
    mz_zip_archive zip{};
    if (!mz_zip_reader_init_mem(&zip, data, size, 0))
        return;
    const mz_uint n = mz_zip_reader_get_num_files(&zip);
    for (mz_uint i = 0; i < n; ++i) {
        mz_zip_archive_file_stat stat;
        if (!mz_zip_reader_file_stat(&zip, i, &stat))
            break;
        const auto out_path = (dir / stat.m_filename).lexically_normal();
        std::error_code ec;
        // extract_to_file() refuses directory/unsupported entries, and fopen(out_path, "wb") fails
        // for a path naming a directory or one with a missing parent; upstream then returns false
        // before reaching later entries.
        const bool writable = !stat.m_is_directory && stat.m_is_supported && !out_path.filename().empty() &&
            !std::filesystem::is_directory(out_path, ec) &&
            std::filesystem::is_directory(out_path.parent_path(), ec);
        if (escapes(dir, out_path) && writable) {
            std::fprintf(stderr, "zip slip: compat::install_db would write entry %u \"%s\" to %s, outside %s\n",
                i, stat.m_filename, out_path.c_str(), dir.c_str());
            std::abort();
        }
        if (!writable || !mz_zip_reader_extract_to_callback(&zip, i, discard, nullptr, 0))
            break;
    }
    mz_zip_reader_end(&zip);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const auto &dir = mayhem_fuzz::scratch_dir();

    CompatState state;
    (void)compat::parse_ver_resp(state, std::string(reinterpret_cast<const char *>(data), size));

    mayhem_fuzz::reset_scratch();
    check_zip_slip(dir, data, size);
    (void)compat::install_db(state, dir, std::span<const uint8_t>(data, size), "fuzz");

    CompatState cached;
    mayhem_fuzz::reset_scratch();
    mayhem_fuzz::write_file(dir / "app_compat_db.xml", data, size);
    if (compat::load_from_disk(cached, dir))
        (void)compat::get_app_compat(cached, cached.app_compat_db.begin()->first);
    return 0;
}
