#!/usr/bin/env bash
#
# mayhem/build.sh — build the Vita3K fuzz harnesses and the known-answer oracle.
#
# Vita3K's full CMake build needs Qt >= 6.11, ~28 submodules and a JIT; the harnessed parsers
# live in small translation units of the `packages`, `np`, `patch` and `util` libraries that
# compile on their own. This script compiles exactly those upstream sources (unmodified) with
# $SANITIZER_FLAGS $DEBUG_FLAGS, links them into each harness, and builds the same sources a
# second time with normal flags for mayhem/test.sh. Third-party submodule code (fmt, spdlog,
# pugixml, libb64, libzrif, zrif2rif) comes pinned from /opt/toolchains/deps (see Dockerfile);
# the zRIF decoder sources among them are compiled here, instrumented, with the project.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
D=/opt/toolchains/deps
dep() { local m=( "$D/$1"-* ); echo "${m[0]}"; }
FMT=$(dep fmt); SPDLOG=$(dep spdlog); PUGI=$(dep pugixml); B64=$(dep libb64); ZRIF=$(dep libzrif); PFS=$(dep psvpfsparser)

V=vita3k
INC=( -I"$FMT/include" -I"$SPDLOG/include" -I"$PUGI/include" -I"$B64/include" -I"$ZRIF/include" -I"$PFS/include"
      -I$V/util/include -I$V/io/include -I$V/packages/include -I$V/np/include -I$V/patch/include
      -I$V/cpu/include -I$V/http/include -I$V/mem/include -I$V/emuenv/include -I$V/config/include
      -I$V/features/include -I$V/compat/include -I$V/input/include -I$V/renderer/include -I$V/cheat/include
      -I$V/module/include
      -Iexternal/miniz -Imayhem/harnesses )
DEFS=( -DFMT_HEADER_ONLY -DSPDLOG_FMT_EXTERNAL -DSPDLOG_HEADER_ONLY )
CXXSTD=( -std=c++23 )
LIBS=( "$PUGI/lib/libpugixml.a" -lSDL3 -lcurl -lz -lpthread )

# Upstream sources the harnesses reach (compiled unmodified).
PROJECT_SRCS=(
  $V/packages/src/sfo.cpp
  $V/packages/src/license.cpp
  $V/np/src/trophy/trp_parser.cpp
  $V/patch/src/patch.cpp
  $V/patch/src/patch_xml.cpp
  $V/patch/src/util.cpp
  $V/patch/src/instructions.cpp
  $V/util/src/string_utils.cpp
  $V/util/src/fs_utils.cpp
  $V/util/src/net_utils.cpp
  $V/compat/src/compat.cpp
  $V/renderer/src/texture/pvrt-dec.cpp
  $V/cheat/src/parser.cpp
)
# C sources compiled with the project: the in-tree miniz (compat database zip) and the zRIF
# decoder submodules (libb64, libzrif, psvpfsparser's zrif2rif). They parse the fuzzed bytes
# themselves, so they are instrumented like the upstream sources, not prebuilt in the image.
PROJECT_CSRCS=(
  external/miniz/miniz.c
  "$B64/src/src/cdecode.c"
  "$B64/src/src/cencode.c"
  "$ZRIF/src/src/keyflate.c"
)
PROJECT_SRCS+=( "$PFS/src/zrif2rif.cpp" )
TARGETS=( sfo trp patch_txt patch_xml zrif http compat texture cheat )

OUT=mayhem/out
mkdir -p "$OUT/fuzz" "$OUT/test"

# compile <objdir> <flags...> -- <sources...>
compile() {
  local dir=$1; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=( "$1" ); shift; done; shift
  printf '%s\n' "$@" | xargs -P "$MAYHEM_JOBS" -I{} sh -c '
    src="$1"; shift; dir="$1"; shift
    obj="$dir/$(echo "$src" | tr / _).o"
    exec "$CXX" "$@" -c "$src" -o "$obj"' _ {} "$dir" "${flags[@]}"
}
# compile_c <objdir> <flags...> -- <sources...>  (same, with $CC)
compile_c() {
  local dir=$1; shift
  local flags=()
  while [ "$1" != "--" ]; do flags+=( "$1" ); shift; done; shift
  printf '%s\n' "$@" | xargs -P "$MAYHEM_JOBS" -I{} sh -c '
    src="$1"; shift; dir="$1"; shift
    obj="$dir/$(echo "$src" | tr / _).o"
    exec "$CC" "$@" -c "$src" -o "$obj"' _ {} "$dir" "${flags[@]}"
}
objs() { local dir=$1; shift; for s in "$@"; do echo "$dir/$(echo "$s" | tr / _).o"; done; }

# 1) Sanitized project objects + harnesses (libFuzzer and standalone).
FUZZ_FLAGS=( $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1 "${CXXSTD[@]}" "${DEFS[@]}" "${INC[@]}" )
FUZZ_CFLAGS=( $SANITIZER_FLAGS -fsanitize=fuzzer-no-link $DEBUG_FLAGS -O1 "${INC[@]}" )
compile "$OUT/fuzz" "${FUZZ_FLAGS[@]}" -- "${PROJECT_SRCS[@]}"
compile_c "$OUT/fuzz" "${FUZZ_CFLAGS[@]}" -- "${PROJECT_CSRCS[@]}"
mapfile -t POBJS < <(objs "$OUT/fuzz" "${PROJECT_SRCS[@]}" "${PROJECT_CSRCS[@]}")
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OUT/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/fuzz/standalone_main.o"
for t in "${TARGETS[@]}"; do
  $CXX "${FUZZ_FLAGS[@]}" -c mayhem/harnesses/fuzz_$t.cc -o "$OUT/fuzz/harness_$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/harness_$t.o" "${POBJS[@]}" \
      "$OUT/fuzz/lsan_off.o" "${LIBS[@]}" -o "$OUT/fuzz_$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OUT/fuzz/harness_$t.o" "$OUT/fuzz/standalone_main.o" "${POBJS[@]}" \
      "$OUT/fuzz/lsan_off.o" "${LIBS[@]}" -o "$OUT/fuzz_$t-standalone"
done

# 2) Oracle build: the same upstream sources with normal flags (no sanitizers), linked into the
#    known-answer test and upstream's own gtest suites.
TEST_FLAGS=( -O2 $COVERAGE_FLAGS "${CXXSTD[@]}" "${DEFS[@]}" "${INC[@]}" )
compile "$OUT/test" "${TEST_FLAGS[@]}" -- "${PROJECT_SRCS[@]}"
compile_c "$OUT/test" -O2 $COVERAGE_FLAGS "${INC[@]}" -- "${PROJECT_CSRCS[@]}"
mapfile -t TOBJS < <(objs "$OUT/test" "${PROJECT_SRCS[@]}" "${PROJECT_CSRCS[@]}")
$CXX "${TEST_FLAGS[@]}" mayhem/tests/parsers_kat.cc "${TOBJS[@]}" "${LIBS[@]}" $COVERAGE_FLAGS -o "$OUT/parsers_kat"
# Upstream's four ctest suites (vita3k/{util,mem,module,cheat}/CMakeLists.txt add_test), each
# linked as upstream links it: util-tests and module-tests are header-only, mem-tests links
# mem/src/{mem,allocator}.cpp, cheat-tests adds cheat/src/{cheat,search}.cpp on top of mem and the
# oracle objects above (parser.cpp, string_utils, fs_utils). Tracy stays off (TRACY_ENABLE undefined), as in a Release build.
SUITE_SRCS=( $V/mem/src/mem.cpp $V/mem/src/allocator.cpp $V/cheat/src/cheat.cpp $V/cheat/src/search.cpp )
compile "$OUT/test" "${TEST_FLAGS[@]}" -- "${SUITE_SRCS[@]}"
MEM_OBJS=( $(objs "$OUT/test" $V/mem/src/mem.cpp $V/mem/src/allocator.cpp) )
CHEAT_OBJS=( $(objs "$OUT/test" $V/cheat/src/cheat.cpp $V/cheat/src/search.cpp) "${TOBJS[@]}" )
GTEST=( -lgtest -lgtest_main -lpthread $COVERAGE_FLAGS )
$CXX "${TEST_FLAGS[@]}" $V/util/tests/intrusive_list_tests.cpp "${GTEST[@]}" -o "$OUT/intrusive_list_tests"
$CXX "${TEST_FLAGS[@]}" $V/module/tests/arg_layout_tests.cpp "${GTEST[@]}" -o "$OUT/module_tests"
$CXX "${TEST_FLAGS[@]}" $V/mem/tests/allocator_tests.cpp $V/mem/tests/first_fit_tests.cpp \
    $V/mem/tests/guest_copy_tests.cpp "${MEM_OBJS[@]}" "${GTEST[@]}" -o "$OUT/mem_tests"
$CXX "${TEST_FLAGS[@]}" $V/cheat/tests/cheat_tests.cpp "${CHEAT_OBJS[@]}" "${MEM_OBJS[@]}" "${LIBS[@]}" "${GTEST[@]}" \
    -o "$OUT/cheat_tests"

echo "built: $(cd "$OUT" && ls fuzz_* parsers_kat intrusive_list_tests module_tests mem_tests cheat_tests | tr '\n' ' ')"
