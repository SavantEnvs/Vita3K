// Known-answer tests for the Vita3K parsers the fuzz targets reach (mayhem/ layer).
// Each check feeds a fixed input to the upstream code and compares the parsed result to
// the value the format defines. Prints "PASS <name>" / "FAIL <name>" per check and a
// final "KAT passed=<n> failed=<m>" line that mayhem/test.sh reads.
#include <cheat/cheat.h>
#include <compat/functions.h>
#include <compat/state.h>
#include <np/trophy/trp_parser.h>
#include <packages/license.h>
#include <packages/sfo.h>
#include <patch/patch.h>
#include <util/net_utils.h>

using namespace net_utils;

#include <spdlog/spdlog.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

static int passed = 0, failed = 0;
static void check(bool ok, const char *name) {
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    (ok ? passed : failed)++;
}

static void put32(std::vector<uint8_t> &v, size_t off, uint32_t x) { std::memcpy(&v[off], &x, 4); }
static void put16(std::vector<uint8_t> &v, size_t off, uint16_t x) { std::memcpy(&v[off], &x, 2); }
static void put32be(std::vector<uint8_t> &v, size_t off, uint32_t x) {
    for (int i = 0; i < 4; i++)
        v[off + i] = uint8_t(x >> (24 - 8 * i));
}
static void put64be(std::vector<uint8_t> &v, size_t off, uint64_t x) {
    for (int i = 0; i < 8; i++)
        v[off + i] = uint8_t(x >> (56 - 8 * i));
}

// A param.sfo with APP_VER, PARENTAL_LEVEL (u32), TITLE and TITLE_ID.
static std::vector<uint8_t> make_sfo() {
    struct E {
        const char *key;
        uint16_t fmt;
        std::string val;
        uint32_t num;
    };
    const E es[] = { { "APP_VER", 0x0204, "01.00", 0 }, { "PARENTAL_LEVEL", 0x0404, "", 5 },
        { "TITLE", 0x0204, "  Hello\nWorld  ", 0 }, { "TITLE_ID", 0x0204, "PCSA00001", 0 } };
    const size_t n = 4, idx = 20 + 16 * n;
    std::string keys;
    std::vector<uint16_t> koff;
    for (auto &e : es) {
        koff.push_back(uint16_t(keys.size()));
        keys += e.key;
        keys += '\0';
    }
    while (keys.size() % 4)
        keys += '\0';
    std::vector<uint8_t> data;
    std::vector<uint32_t> doff, dlen;
    for (auto &e : es) {
        doff.push_back(uint32_t(data.size()));
        if (e.fmt == 0x0404) {
            data.resize(data.size() + 4);
            std::memcpy(&data[data.size() - 4], &e.num, 4);
            dlen.push_back(4);
        } else {
            for (char c : e.val)
                data.push_back(uint8_t(c));
            data.push_back(0);
            dlen.push_back(uint32_t(e.val.size() + 1));
        }
        while (data.size() % 4)
            data.push_back(0);
    }
    std::vector<uint8_t> v(idx + keys.size() + data.size());
    put32(v, 0, 0x46535000);
    put32(v, 4, 0x101);
    put32(v, 8, uint32_t(idx));
    put32(v, 12, uint32_t(idx + keys.size()));
    put32(v, 16, uint32_t(n));
    for (size_t i = 0; i < n; i++) {
        size_t o = 20 + 16 * i;
        put16(v, o, koff[i]);
        put16(v, o + 2, es[i].fmt);
        put32(v, o + 4, dlen[i]);
        put32(v, o + 8, (dlen[i] + 3) & ~3u);
        put32(v, o + 12, doff[i]);
    }
    std::memcpy(&v[idx], keys.data(), keys.size());
    std::memcpy(&v[idx + keys.size()], data.data(), data.size());
    return v;
}

static void test_sfo() {
    const auto v = make_sfo();
    sfo::SfoAppInfo info;
    check(sfo::get_param_info(info, v, 1), "sfo.get_param_info.accepts");
    check(info.app_version == "1.00", "sfo.app_version_strips_leading_zero");
    check(info.app_title == "Hello World", "sfo.title_newline_and_trim");
    check(info.app_title_id == "PCSA00001", "sfo.title_id");
    check(info.app_savedata == "PCSA00001", "sfo.savedata_falls_back_to_title_id");
    SfoFile f;
    std::string out;
    check(sfo::load(f, v) && f.entries.size() == 5, "sfo.load.entries");
    check(sfo::get_data_by_key(out, f, "PARENTAL_LEVEL") && out == "5", "sfo.uint32_value");
    check(sfo::get_data_by_id(out, f, 0xc) && out == "PCSA00001", "sfo.get_data_by_id");
    auto bad = v;
    bad[1] = 'X'; // magic bytes are 00 'P' 'S' 'F'

    check(!sfo::load(f, bad), "sfo.rejects_bad_magic");
}

static void test_trp() {
    // Header: magic, at 0x10 the entry count and entry-table offset (0x40), two 0x40-byte records.
    std::vector<uint8_t> v(0x40 + 2 * 0x40 + 8, 0);
    put32be(v, 0, 0xDCA24D00); // bytes DC A2 4D 00 = 0x004DA2DC read little-endian
    put32be(v, 0x10, 2);
    put32be(v, 0x14, 0x40);
    std::memcpy(&v[0x40], "TROPCONF.SFM", 13);
    put64be(v, 0x40 + 0x20, 0xC0);
    put64be(v, 0x40 + 0x28, 3);
    std::memcpy(&v[0x80], "ICON0.PNG", 10);
    put64be(v, 0x80 + 0x20, 0xC3);
    put64be(v, 0x80 + 0x28, 5);
    std::memcpy(&v[0xC0], "abcHELLO", 8);
    size_t pos = 0;
    np::trophy::TRPFile trp;
    trp.seek_func = [&](int a) {
        pos = uint32_t(a);
        return true;
    };
    trp.read_func = [&](void *d, uint32_t n) {
        if (pos > v.size() || n > v.size() - pos)
            return false;
        std::memcpy(d, &v[pos], n);
        pos += n;
        return true;
    };
    check(trp.header_parse(), "trp.header_parse");
    check(trp.entries.size() == 2 && trp.entries[1].offset == 0xC3 && trp.entries[1].size == 5, "trp.entry_table");
    check(trp.search_file("ICON0.PNG") == 1 && trp.search_file("NOPE") == -1, "trp.search_file");
    std::string got;
    trp.get_entry_data(1, [&](void *s, uint32_t n) {
        got.append(static_cast<char *>(s), n);
        return true;
    });
    check(got == "HELLO", "trp.entry_data");
}

static void test_patch() {
    const char *d = std::getenv("TMPDIR");
    std::string tmpl = std::string(d && *d ? d : "/tmp") + "/vita3k-kat-XXXXXX";
    fs::path dir = mkdtemp(tmpl.data());
    std::ofstream(dir / "PCSA00001.txt") << "# comment\n[eboot.bin]\n0:0xA994 0x01 0x20\n1:0x10 t1_mov(0, 1)\nbad line\n";
    const auto p = get_patches(dir, "PCSA00001", "eboot.bin");
    check(p.size() == 2, "patch_txt.count");
    check(p.size() >= 1 && p[0].seg == 0 && p[0].offset == 0xA994 && p[0].values == std::vector<uint8_t>{ 0x01, 0x20 }, "patch_txt.bytes");
    check(p.size() >= 2 && p[1].seg == 1 && p[1].offset == 0x10 && p[1].values == std::vector<uint8_t>{ 0x01, 0x20 }, "patch_txt.t1_mov");

    const std::string xml = R"(<Patch><TitleID><ID>PCSA00001</ID></TitleID>
<Metadata Title="Game" Name="60fps" Author="me" PatchVer="1.0" AppVer="01.00" AppElf="eboot.bin" NID="0x12345678">
<PatchList><Line Type="bytes" Address="0:0x100" Value="0x0120"/><Line Type="float" Address="0:0" Value="1"/></PatchList>
</Metadata></Patch>)";
    PatchEntries es;
    check(parse_patch_entries(xml, es) && es.size() == 1, "patch_xml.entries");
    check(!es.empty() && es[0].name == "60fps" && es[0].patches.size() == 1 && es[0].patches[0].offset == 0x100, "patch_xml.fields");
    check(!es.empty() && patch_entry_matches(es[0], "PCSA00001", "eboot.bin", "01.00", 0x12345678), "patch_xml.matches");
    check(!es.empty() && !patch_entry_matches(es[0], "PCSA00001", "eboot.bin", "01.00", 0x1), "patch_xml.nid_mismatch");
    std::filesystem::remove_all(dir);
}

static void test_http() {
    SceRequestResponse r;
    check(parseResponse("HTTP/1.1 404 Not Found\r\nContent-Length: 17\r\nServer: x\r\n\r\n", r), "http.parseResponse");
    check(r.httpVer == "1.1" && r.statusCode == 404 && r.reasonPhrase == "Not Found", "http.status_line");
    check(r.contentLength == 17 && r.headers.size() == 2, "http.headers");
    SceRequestResponse r2;
    check(!parseResponse("FTP/1.1 200 OK\r\n\r\n", r2), "http.rejects_non_http");
    parsedUrl u;
    parse_url("https://example.com:727/a/b.php?x=1#frag", u);
    check(!u.invalid && u.scheme == "https" && u.hostname == "example.com" && u.port == "727", "url.host_port");
    check(u.path == "/a/b.php", "url.path");
    parsedUrl c;
    parse_url("http://user:pw@example.com/x", c);
    check(c.username == "user" && c.password == "pw", "url.userinfo");
    parsedUrl o;
    parse_url("http:opaque", o);
    check(o.invalid, "url.opaque_is_invalid");
}

static void test_zrif() {
    check(!validate_zrif(""), "zrif.rejects_empty");
    check(!validate_zrif("bm90IGEgemxpYiBzdHJlYW0="), "zrif.rejects_non_deflate");
}

static void test_compat() {
    CompatState st;
    st.db_updated_at = "2026-01-01 00:00:00Z";
    auto v = compat::parse_ver_resp(st, "<p>Last updated: 2026-02-03 04:05:06Z</p>");
    check(v && v->latest_ver == "2026-02-03 04:05:06Z" && v->needs_update, "compat.ver_resp.newer");
    check(!compat::parse_ver_resp(st, "no version here"), "compat.ver_resp.missing");

    char tmpl[] = "/tmp/vita3k-kat-XXXXXX";
    if (!mkdtemp(tmpl)) {
        check(false, "compat.mkdtemp");
        return;
    }
    const std::filesystem::path dir(tmpl);
    std::ofstream(dir / "app_compat_db.xml") << R"(<?xml version="1.0"?>
<compatibility version="1" issue_count="7" iso_db_updated_at="2026-01-01 00:00:00Z">
<app title_id="PCSE00001"><issue_id>12</issue_id><updated_at>1700000000</updated_at><labels><label>920344019</label></labels></app>
<app title_id="PCSB00002"><issue_id>13</issue_id><labels><label>1344750319</label></labels></app>
<app title_id="BAD00003"><issue_id>14</issue_id></app>
</compatibility>)";
    CompatState db;
    check(compat::load_from_disk(db, dir), "compat.load_from_disk");
    check(db.db_issue_count == 7 && db.app_compat_db.size() == 2, "compat.entries_skip_invalid_title");
    check(compat::get_app_compat(db, "PCSE00001") == PLAYABLE && compat::get_app_compat(db, "PCSB00002") == BOOTABLE
            && compat::get_app_compat(db, "BAD00003") == UNKNOWN && db.app_compat_db["PCSE00001"].issue_id == 12,
        "compat.labels_to_state");
    std::filesystem::remove_all(dir);
}

// Mirrors upstream's vita3k/cheat/tests/cheat_tests.cpp parse case (that suite also needs
// MemState, so its binary is not built here).
static void test_cheat() {
    char tmpl[] = "/tmp/vita3k-kat-XXXXXX";
    if (!mkdtemp(tmpl)) {
        check(false, "cheat.mkdtemp");
        return;
    }
    const std::filesystem::path path = std::filesystem::path(tmpl) / "PCSA00001.psv";
    std::ofstream(path) << "# PCSA00001 Test Game\n_V0 Off by default\n$0200 81000000 0000000A\n"
                           "$0200 81000004 0000000B\n\n_V1 On at boot\n$0100 81000008 00000063\n";
    const auto f = cheat::parse_cheat_file(path, "PCSA00001");
    check(f.cheats.size() == 2 && f.header == "PCSA00001 Test Game", "cheat.parse.count_header");
    check(f.cheats.size() == 2 && f.cheats[0].name == "Off by default" && !f.cheats[0].enabled_on_boot
            && f.cheats[0].lines.size() == 2 && f.cheats[1].enabled_on_boot,
        "cheat.parse.names_boot_flags");
    check(f.cheats.size() == 2 && f.cheats[1].lines.size() == 1 && f.cheats[1].lines[0].control == 0x0100
            && f.cheats[1].lines[0].first == 0x81000008u && f.cheats[1].lines[0].second == 0x63u,
        "cheat.parse.code_line");
    std::filesystem::remove_all(tmpl);
}

int main() {
    spdlog::set_level(spdlog::level::off);
    test_sfo();
    test_trp();
    test_patch();
    test_http();
    test_zrif();
    test_compat();
    test_cheat();
    std::printf("KAT passed=%d failed=%d\n", passed, failed);
    return failed ? 1 : 0;
}
