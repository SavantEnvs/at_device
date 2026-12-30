#!/usr/bin/env bash
#
# mayhem/build.sh — builds, per AT-modem chip class listed in mayhem/chips.txt:
#   fuzz_urc_<chip>   modem output (URC lines + data stream) through the class's URC handlers (fuzz_urc.c)
#   fuzz_resp_<chip>  modem answers to the class's commands through its response parsers (fuzz_resp.c)
# each with a `-standalone` reproducer, plus the functional oracle binaries (urc_selftest_<chip>,
# resp_selftest_<chip>) that test.sh runs. Chips are built in parallel.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS STANDALONE_FUZZ_MAIN

cd "$SRC"
export SRC

# RT-Thread headers + AT component, cached in the image by the Dockerfile (no network here).
RTT=/opt/toolchains/deps/rt-thread-a9d6e96/src
[ -d "$RTT/components/net/at" ] || { echo "missing $RTT (Dockerfile step)" >&2; exit 1; }
export RTT

# Leak detection off at build time (SPEC §6.2 item 15).
LSAN_OFF="$(mktemp -d)/lsan_off.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$LSAN_OFF"
export LSAN_OFF

build_chip() {
  local chip="$1" up
  up=$(echo "$chip" | tr a-z A-Z)
  local INC=(-I"$SRC" -I"$SRC/mayhem" -I"$SRC/mayhem/shim"
     -I"$RTT/include" -I"$RTT/components/net/at/include" -I"$RTT/components/net/at/at_socket"
     -I"$RTT/components/net/at/src" -I"$RTT/components/net/netdev/include"
     -I"$RTT/components/net/sal/include" -I"$RTT/components/net/sal/include/socket"
     -I"$RTT/components/net/sal/include/socket/sys_socket" -I"$RTT/components/net/sal/include/dfs_net"
     -I"$RTT/components/drivers/include" -I"$SRC/inc" -I"$SRC/src")
  local DEFS=(-DCHIP="$chip" -DAT_DEVICE_USING_"$up" -DCHIP_SOCKET_SRC="\"class/$chip/at_socket_$chip.c\"" -I"$SRC/class/$chip")
  local W=(-w)   # the RT-Thread driver code is warning-heavy (pointer/int casts); not ours to fix
  local COMMON=("$SRC/mayhem/rtt_shim.c" "$RTT/components/net/at/src/at_utils.c")

  # ---- URC handlers ----
  local USRCS=("$SRC/mayhem/fuzz_urc.c" "${COMMON[@]}")
  # 1) fuzzer binary: harness, the chip's class code and RT-Thread's AT client, all sanitized, DWARF 3.
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${W[@]}" "${INC[@]}" "${DEFS[@]}" \
      "${USRCS[@]}" "$LSAN_OFF" -o "$SRC/fuzz_urc_$chip"
  # 2) standalone reproducer (one input file, no libFuzzer runtime)
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "${W[@]}" "${INC[@]}" "${DEFS[@]}" "$STANDALONE_FUZZ_MAIN" \
      "${USRCS[@]}" "$LSAN_OFF" -o "$SRC/fuzz_urc_$chip-standalone"
  # 3) functional oracle: normal flags, no sanitizers; prints what the handlers delivered.
  $CC -O1 -g $COVERAGE_FLAGS -DURC_SELFTEST "${W[@]}" "${INC[@]}" "${DEFS[@]}" \
      "${USRCS[@]}" -o "$SRC/urc_selftest_$chip"

  # ---- response parsers: which of the class's entry points exist differs per chip ----
  local DEV="$SRC/class/$chip/at_device_$chip.c"
  local RDEFS=("${DEFS[@]}" -DCHIP_DEVICE_SRC="\"class/$chip/at_device_$chip.c\"")
  grep -q "^static int ${chip}_netdev_set_info(" "$DEV" && RDEFS+=(-DHAVE_SET_INFO)
  # ml307 and m6315 feed sscanf() the NULL that at_resp_get_line_by_kw() returns when the ping answer has
  # no "+MPING:"/"+QPING:" line, so any input without one crashes: their ping is left out (known-findings/).
  case " ml307 m6315 " in
    *" $chip "*) ;;
    *) grep -q "^static int ${chip}_netdev_ping(" "$DEV" && RDEFS+=(-DHAVE_PING) ;;
  esac
  grep -q "wifi_ssid" "$SRC/class/$chip/at_device_$chip.h" && RDEFS+=(-DHAVE_WIFI)
  grep -q "recv_line_num" "$SRC/class/$chip/at_device_$chip.h" && RDEFS+=(-DHAVE_RECV_LINE_NUM)
  local RSRCS=("$SRC/mayhem/fuzz_resp.c" "$SRC/mayhem/chip_socket_tu.c" "${COMMON[@]}" "$RTT/components/net/netdev/src/netdev_ipaddr.c")
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "${W[@]}" "${INC[@]}" "${RDEFS[@]}" \
      "${RSRCS[@]}" "$LSAN_OFF" -o "$SRC/fuzz_resp_$chip"
  $CC $SANITIZER_FLAGS $DEBUG_FLAGS "${W[@]}" "${INC[@]}" "${RDEFS[@]}" "$STANDALONE_FUZZ_MAIN" \
      "${RSRCS[@]}" "$LSAN_OFF" -o "$SRC/fuzz_resp_$chip-standalone"
  $CC -O1 -g $COVERAGE_FLAGS -DRESP_SELFTEST "${W[@]}" "${INC[@]}" "${RDEFS[@]}" \
      "${RSRCS[@]}" -o "$SRC/resp_selftest_$chip"
}
export -f build_chip

read -r -a CHIPS < "$SRC/mayhem/chips.txt"
printf '%s\n' "${CHIPS[@]}" | xargs -P "$MAYHEM_JOBS" -I{} bash -c 'set -euo pipefail; build_chip {}'
