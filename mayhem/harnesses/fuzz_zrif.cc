// zRIF licence strings (`--zrif` on the CLI, the licence field of the PKG installer):
// validate_zrif() (vita3k/packages/src/license.cpp) then zrif2rif(), the conversion
// create_license() runs on a key that validated.
#include "common.h"

#include <packages/license.h>
#include <zrif2rif.h>

#include <cstdint>
#include <fstream>
#include <string>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string zrif(reinterpret_cast<const char *>(data), size);
    if (!validate_zrif(zrif))
        return 0;
    mayhem_fuzz::reset_scratch();
    std::ofstream out(mayhem_fuzz::scratch_dir() / "temp_licence.rif", std::ios::binary);
    zrif2rif(zrif, out);
    return 0;
}
