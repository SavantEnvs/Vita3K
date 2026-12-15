// param.sfo parser: every installed app, package, save and add-on carries one, and
// Vita3K parses it with sfo::get_param_info / sfo::load (vita3k/packages/src/sfo.cpp).
#include "common.h"

#include <packages/sfo.h>

#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::vector<uint8_t> buf(data, data + size);

    // The app-info path used when listing/installing apps (sys_lang 1 = English).
    sfo::SfoAppInfo info;
    sfo::get_param_info(info, buf, 1);

    // The lower-level API used by the package installers and IO code.
    SfoFile file;
    if (sfo::load(file, buf)) {
        std::string out;
        for (int id = 0; id < 16; id++)
            sfo::get_data_by_id(out, file, id);
        sfo::get_data_by_key(out, file, "APP_VER");
        sfo::get_data_by_key(out, file, "TITLE_ID");
    }
    return 0;
}
