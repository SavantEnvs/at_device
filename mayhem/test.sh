#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer tests of the AT-modem URC receive handlers (built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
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


# at_device has no test suite of its own. This oracle drives each chip's real URC handlers (through
# RT-Thread's real AT client, see mayhem/fuzz_urc.c) with known modem output and asserts exactly what
# reaches the socket layer: the payload length and bytes. A no-op/neutered build prints nothing and fails.
passed=0; failed=0
expect() {   # <chip> <printf-format input> <expected stdout>
  local chip="$1" input="$2" want="$3" got
  local bin="$SRC/urc_selftest_$chip" f
  [ -x "$bin" ] || { echo "FAIL $chip: $bin missing (build.sh bug)"; failed=$((failed+1)); return; }
  f=$(mktemp); printf "$input" > "$f"
  got=$("$bin" "$f" 2>/dev/null); rm -f "$f"
  if [ "$got" == "$want" ]; then passed=$((passed+1)); else
    echo "FAIL $chip: input '$input' want '$want' got '$got'"; failed=$((failed+1)); fi
}
R5='recv len=5 data=hello'
expect mw31    '+CIPEVENT:SOCKET,0,5,hello\r\nOK\r\n' "$R5"
expect mw31    ':SOCKET,1,12,hello world!\r\n'        'recv len=12 data=hello world!'
expect mw31    '+CIPEVENT:SOCKET,0,9,short'           ''
expect esp8266 '+IPD,1,5:hello'                       "$R5"
expect esp8266 '+IPD,0,3:abcdef'                      'recv len=3 data=abc'
expect esp8266 '+IPD,0,9:abc'                         ''
expect esp32   '+IPD,1,5:hello'                       "$R5"
expect rw007   '+IPD,1,5:hello'                       "$R5"
expect ec20    '+QIURC: "recv",0,5\r\nhello'          "$R5"
expect ec200x  '+QIURC: "recv",0,5\r\nhello'          "$R5"
expect bc26    '+QIURC: "recv",0,5\r\nhello'          "$R5"
expect bc28    '+NSONMI:1,1.2.3.4,80,5,68656C6C6F\r\n' "$R5"
expect m26     '+RECEIVE: 1,5\r\nhello'               "$R5"
expect sim800c '+RECEIVE,1,5:\r\nhello'               "$R5"
expect ml307   '+MIPURC: "rtcp",0,5,hello\r\n'        "$R5"
expect a9g     '+CIPRCV,1,5:hello\r\n'               "$R5"
expect air720  '+RECEIVE,1,5:\r\nhello'              "$R5"
expect m6315   '+RECEIVE:1,5:\r\nhello'              "$R5"
expect n21     '+TCPRECV: 1,5,hello\r\n'            "$R5"
expect n58     '+TCPRECV: 1,5,hello\r\n'            "$R5"
expect n720    '$MYURCREAD: 1\r\n$MYNETREAD: 1,5\r\nhello' "$R5"
expect sim76xx '+IPD5:\r\nhello'                     "$R5"
echo "known-answer URC cases: $passed passed, $failed failed"

# Response parsers: the modem's answers to the class's own commands (mayhem/fuzz_resp.c) come from a
# file, one NUL-separated chunk per operation (init, netdev info, ping, connect, send, resolve, close).
# The binary prints what the parsers extracted: netdev IP and DNS servers, ping reply, resolved address.
expect_resp() {   # <chip> <seed file> <expected output>
  local chip="$1" seed="$2" want="$3" got
  local bin="$SRC/resp_selftest_$chip"
  [ -x "$bin" ] || { echo "FAIL resp $chip: $bin missing (build.sh bug)"; failed=$((failed+1)); return; }
  got=$("$bin" "$seed" 2>/dev/null)
  if [ "$got" == "$want" ]; then passed=$((passed+1)); else
    echo "FAIL resp $chip: want '$want' got '$got'"; failed=$((failed+1)); fi
}
expect_resp ec20   "$SRC/mayhem/fuzz_resp_ec20/testsuite/s1"   'ip=10.1.2.3 dns=8.8.8.8,114.114.114.114 ping=93.184.216.34 len=32 ticks=150 ttl=52 resolved='
expect_resp ec200x "$SRC/mayhem/fuzz_resp_ec200x/testsuite/s1" 'ip=0.0.0.0 dns=0.0.0.0,0.0.0.0 ping=93.184.216.34 len=32 ticks=150 ttl=52 resolved='
expect_resp bc26   "$SRC/mayhem/fuzz_resp_bc26/testsuite/s1"   'ip=0.0.0.0 dns=0.0.0.0,0.0.0.0 ping=93.184.216.34 len=32 ticks=150 ttl=52 resolved='
echo "known-answer cases (URC + response parsers): $passed passed, $failed failed"
emit_ctrf "urc-known-answer" "$passed" "$failed" 0
