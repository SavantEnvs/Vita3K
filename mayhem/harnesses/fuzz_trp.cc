// Trophy pack (.trp) parser: np::trophy::TRPFile (vita3k/np/src/trophy/trp_parser.cpp).
// The emulator drives it with seek/read callbacks over the TRP file a game ships; here
// the callbacks read the fuzz input the same way (a bounded cursor over the bytes).
#include "common.h"

#include <np/trophy/trp_parser.h>

#include <cstdint>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    size_t pos = 0;
    np::trophy::TRPFile trp;
    // Same semantics as the emulator's callbacks (np/src/trophy/context.cpp): an
    // absolute seek of a uint32 offset (lseek accepts any offset), and a read that
    // fails when it would run past the end of the file.
    trp.seek_func = [&](int amount) {
        pos = static_cast<uint32_t>(amount);
        return true;
    };
    trp.read_func = [&](void *dest, uint32_t amount) {
        if (pos > size || amount > size - pos)
            return false;
        std::memcpy(dest, data + pos, amount);
        pos += amount;
        return true;
    };

    if (!trp.header_parse())
        return 0;

    trp.search_file("TROPCONF.SFM");
    trp.search_file("TROP.SFM");
    size_t total = 0;
    for (uint32_t i = 0; i < trp.entries.size(); i++) {
        trp.get_entry_data(i, [&](void *src, uint32_t amount) {
            total += amount;
            return src != nullptr;
        });
    }
    return 0;
}
