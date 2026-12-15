#!/usr/bin/env bash
#
# mayhem/test.sh — RUN the suites mayhem/build.sh built (normal flags) and report CTRF.
#   * upstream's four ctest suites (vita3k/*/CMakeLists.txt add_test): util-tests
#     (intrusive_list_tests), module-tests (arg_layout_tests), mem-tests (allocator, first_fit,
#     guest_copy) and cheat-tests (cheat_tests)
#   * mayhem/tests/parsers_kat.cc: known-answer checks on the parsers the fuzz targets reach
#     (param.sfo, trophy TRP, text/XML patches, HTTP response/URL, zRIF)
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"
OUT=mayhem/out

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

GTESTS=( intrusive_list_tests module_tests mem_tests cheat_tests )
for b in "${GTESTS[@]}" parsers_kat; do
  if [ ! -x "$OUT/$b" ]; then
    echo "missing $OUT/$b — mayhem/build.sh must build it" >&2
    emit_ctrf "gtest+kat" 0 1
    exit 1
  fi
done

passed=0; failed=0

# Upstream gtest suites: counts from each one's own summary lines; no summary at all is a failure.
for b in "${GTESTS[@]}"; do
  glog=$("$OUT/$b" 2>&1); grc=$?
  echo "$glog"
  gp=$(echo "$glog" | sed -n 's/^\[  PASSED  \] \([0-9]*\) test.*/\1/p' | tail -1)
  gf=$(echo "$glog" | sed -n 's/^\[  FAILED  \] \([0-9]*\) test.*/\1/p' | tail -1)
  gp=${gp:-0}; gf=${gf:-0}
  if [ "$gp" -eq 0 ] && [ "$gf" -eq 0 ]; then gf=1; fi
  if [ "$grc" -ne 0 ] && [ "$gf" -eq 0 ]; then gf=1; fi
  echo "== $b: passed=$gp failed=$gf"
  passed=$((passed + gp)); failed=$((failed + gf))
done

# Known-answer checks: count PASS/FAIL lines; the closing KAT line must agree with them.
klog=$("$OUT/parsers_kat" 2>&1); krc=$?
echo "$klog"
kp=$(echo "$klog" | grep -c '^PASS ')
kf=$(echo "$klog" | grep -c '^FAIL ')
if ! echo "$klog" | grep -qx "KAT passed=$kp failed=$kf" || [ "$kp" -eq 0 ]; then kf=$((kf + 1)); fi
if [ "$krc" -ne 0 ] && [ "$kf" -eq 0 ]; then kf=1; fi
passed=$((passed + kp)); failed=$((failed + kf))

emit_ctrf "gtest+kat" "$passed" "$failed"
