#!/usr/bin/env bash
# Build and run the Chrony SRC_SelectSource() comparison benchmark.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

cd "${ROOT}"

if [[ ! -f Makefile || ! -f config.h ]]; then
  ./configure --disable-nts --disable-cmdmon --disable-refclock \
    --disable-rtc --without-libcap --without-gnutls
fi

cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I"${ROOT}" \
  -c "${ROOT}/time_trust.c" -o "${ROOT}/time_trust.o"

make chronyd

cc -O2 -g -D_FORTIFY_SOURCE=2 -fPIE -fstack-protector-strong \
  --param=ssp-buffer-size=4 -Wmissing-prototypes -Wshadow -Wall -pthread \
  -I"${ROOT}" -I"${ROOT}/test/unit" \
  -c "${ROOT}/tests/time_trust/chrony_reference_bench.c" \
  -o /tmp/chrony_trust_bench.o

OBJECTS=()
for object in "${ROOT}"/*.o; do
  if [[ "$(basename "${object}")" != "main.o" ]]; then
    OBJECTS+=("${object}")
  fi
done

cc -pie -Wl,-z,relro,-z,now -o /tmp/chrony_trust_bench \
  /tmp/chrony_trust_bench.o "${OBJECTS[@]}" -lm -lnettle -pthread

/tmp/chrony_trust_bench "$@"
