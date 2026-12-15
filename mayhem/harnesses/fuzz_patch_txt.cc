// Text patch files (<patch dir>/<TITLEID>.txt and patchlist.txt), read by
// get_patches() (vita3k/patch/src/patch.cpp) when an app loads (interface.cpp).
#include "common.h"

#include <patch/patch.h>

#include <cstdint>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mayhem_fuzz::reset_scratch();
    fs::path dir = mayhem_fuzz::scratch_dir();
    // Both file names the loader recognises: a per-title file and the shared patchlist
    // (whose [TITLEID, bin] headers select the lines that apply).
    mayhem_fuzz::write_file(dir / "PCSA00000.txt", data, size);
    mayhem_fuzz::write_file(dir / "patchlist.txt", data, size);
    get_patches(dir, "PCSA00000", "eboot.bin");
    return 0;
}
