// Shared helpers for the Vita3K fuzz harnesses (mayhem/ layer, not upstream code).
#pragma once
#include <spdlog/spdlog.h>

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>

namespace mayhem_fuzz {

// Vita3K logs through spdlog's default logger; silence it once so the fuzzer is not
// dominated by console I/O. This is a process-global setting no input can change.
inline void quiet_logs() { spdlog::set_level(spdlog::level::off); }

// A private scratch directory under $TMPDIR (fallback /tmp), created once per process.
// Each input wipes and refills it, so no file survives from one input to the next.
inline const std::filesystem::path &scratch_dir() {
    static const std::filesystem::path dir = [] {
        const char *t = std::getenv("TMPDIR");
        std::string tmpl = std::string(t && *t ? t : "/tmp") + "/vita3k-fuzz-XXXXXX";
        if (!mkdtemp(tmpl.data()))
            std::abort();
        return std::filesystem::path(tmpl);
    }();
    return dir;
}

inline void reset_scratch() {
    std::error_code ec;
    for (const auto &e : std::filesystem::directory_iterator(scratch_dir(), ec))
        std::filesystem::remove_all(e.path(), ec);
}

inline void write_file(const std::filesystem::path &p, const uint8_t *data, size_t size) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char *>(data), static_cast<std::streamsize>(size));
}

} // namespace mayhem_fuzz
