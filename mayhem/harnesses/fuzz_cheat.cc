// Cheat files (vita3k/cheat/src/parser.cpp): the user-supplied/downloaded `<TITLE_ID>.psv`
// cheat lists the cheats dialog loads. The input is written as a cheat file in the scratch
// directory and goes through parse_cheat_file(), then the dialog's write-back path
// (format_code_line() on every code, save_cheat_file(), and a re-parse of what was saved).
// Only the parser is reached: applying a cheat needs guest memory (MemState), not built here.
#include "common.h"

#include <cheat/cheat.h>

#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    mayhem_fuzz::reset_scratch();
    const auto path = mayhem_fuzz::scratch_dir() / "PCSA00001.psv";
    mayhem_fuzz::write_file(path, data, size);

    auto file = cheat::parse_cheat_file(path, "PCSA00001");
    for (const auto &c : file.cheats)
        for (const auto &l : c.lines)
            (void)cheat::format_code_line(l);
    if (cheat::save_cheat_file(file))
        (void)cheat::parse_cheat_file(path, "PCSA00001");
    return 0;
}
