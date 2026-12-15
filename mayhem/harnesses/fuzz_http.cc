// HTTP response and URL parsing (vita3k/util/src/net_utils.cpp): parseResponse() parses
// what a remote server sends back to a guest's sceHttp request; parse_url() parses the
// URL strings guests pass to sceHttpCreateConnectionWithURL / sceHttpUriParse.
#include "common.h"

#include <util/net_utils.h>

using namespace net_utils;

#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerInitialize(int *, char ***) {
    mayhem_fuzz::quiet_logs();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const std::string s(reinterpret_cast<const char *>(data), size);

    SceRequestResponse res;
    parseResponse(s, res);

    parsedUrl url;
    parse_url(s, url);

    // The status line and header block on their own, as sceHttp calls them.
    const auto eol = s.find("\r\n");
    std::string ver, reason;
    int code = 0;
    parseStatusLine(s.substr(0, eol), ver, code, reason);
    HeadersMapType headers;
    std::string raw = eol == std::string::npos ? s : s.substr(eol + 2);
    parseHeaders(raw, headers);
    return 0;
}
