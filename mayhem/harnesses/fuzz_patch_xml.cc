// XML patch list (patchlist.xml + patch_config.xml in the patch dir), downloaded from
// the vita3k-patches release and read by get_xml_patches() (vita3k/patch/src/patch_xml.cpp).
#include "common.h"

#include <patch/patch.h>

#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The downloaded list itself, through the public parser.
    PatchEntries entries;
    if (parse_patch_entries(std::string(reinterpret_cast<const char *>(data), size), entries)) {
        for (const auto &e : entries) {
            const std::string id = e.title_ids.empty() ? std::string("PCSA00000") : e.title_ids.front();
            patch_entry_matches(e, id, "eboot.bin", e.app_ver, 0);
            patch_entry_matches(e, id, e.app_elf, "01.00", 0x12345678);
        }
    }

    // The on-disk path the loader uses: the same bytes as patchlist.xml, with every entry
    // key it produced enabled in patch_config.xml so the matching code runs on them.
    mayhem_fuzz::reset_scratch();
    const fs::path dir = mayhem_fuzz::scratch_dir();
    mayhem_fuzz::write_file(patchlist_xml_path(dir), data, size);
    EnabledPatches enabled;
    for (const auto &e : entries)
        enabled.insert(e.key());
    save_enabled_patches(dir, enabled);
    for (const auto &e : entries) {
        const std::string id = e.title_ids.empty() ? std::string("PCSA00000") : e.title_ids.front();
        get_xml_patches(dir, id, "eboot.bin", e.app_ver, 0);
    }
    return 0;
}
