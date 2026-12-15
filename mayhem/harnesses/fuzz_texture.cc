// Guest texture decoders (vita3k/renderer/src/texture/pvrt-dec.cpp): PVRTC-I/II (2 and 4 bpp)
// and ETC1, the software fallbacks the texture cache runs on guest memory when the host GPU
// lacks the format (decompress_compressed_texture in texture/format.cpp).
//
// Input: byte 0 picks the format, bytes 1-2 / 3-4 the width / height, the rest is the
// compressed texture. As in the emulator, the guest decides the dimensions and the decoder
// reads exactly the texture's compressed size from guest memory, so an input shorter than
// that size is rejected (-1) instead of read past.
//   * PVRT: GXM only accepts power-of-two PVRT textures (the decoder asserts it, TwiddleUV),
//     so the dimensions are 2^0..2^12 (GXM's 4096 limit).
//   * ETC1: block-compressed, so the guest's memory width/height are multiples of the 4x4
//     block (cache.cpp passes pixels_per_stride / memory_height); 4..4096.
#include <renderer/pvrt-dec.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5)
        return -1;
    const uint8_t fmt = data[0] % 5; // 0..3: PVRT 2bpp, 4bpp, II 2bpp, II 4bpp; 4: ETC1
    const uint16_t rw = static_cast<uint16_t>(data[1] | (data[2] << 8));
    const uint16_t rh = static_cast<uint16_t>(data[3] | (data[4] << 8));
    const uint8_t *src = data + 5;
    const size_t src_size = size - 5;

    uint32_t w, h;
    size_t need;
    if (fmt < 4) {
        const bool is_2bpp = (fmt % 2) == 0;
        w = 1u << (rw % 13);
        h = 1u << (rh % 13);
        const uint32_t xt = std::max(w, is_2bpp ? 16u : 8u);
        const uint32_t yt = std::max(h, 8u);
        need = size_t(xt / (is_2bpp ? 8 : 4)) * (yt / 4) * 8;
    } else {
        w = 4u * (1 + rw % 1024);
        h = 4u * (1 + rh % 1024);
        need = size_t(w / 4) * (h / 4) * 8;
    }
    if (src_size < need)
        return -1;

    // Copy exactly the texture's bytes so ASan sees any read past its end.
    std::vector<uint8_t> tex(src, src + need);
    std::vector<uint8_t> out(size_t(w) * h * 4);
    if (fmt < 4)
        pvr::PVRTDecompressPVRTC(tex.data(), (fmt % 2) == 0, w, h, fmt >= 2, out.data());
    else
        pvr::PVRTDecompressETC(tex.data(), w, h, out.data(), 0);
    return 0;
}
