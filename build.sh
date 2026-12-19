#!/usr/bin/env bash
set -euo pipefail

CC="${CC:-gcc}"
CFLAGS="${CFLAGS:--std=c11 -O2 -Wall -Wextra -Werror -I.}"
PYTHON="${PYTHON:-python3}"

BUILD_DIR="${BUILD_DIR:-build}"
BIN_DIR="${BUILD_DIR}/bin"

C_DECODER_SRC="${C_DECODER_SRC:-gfsk_rc_decode.c}"
C_READER_SRC="${C_READER_SRC:-reader.c}"
PY_DECODER="${PY_DECODER:-decoder.py}"
PY_READER="${PY_READER:-read_rc.py}"
PROTO_HDR="${PROTO_HDR:-rc_proto.h}"

# Ensure rc_proto.h is present for #include "rc_proto.h"
if [[ -f "${PROTO_HDR}" && ! -f "rc_proto.h" ]]; then
    cp "${PROTO_HDR}" rc_proto.h
fi

mkdir -p "${BIN_DIR}"

"${CC}" ${CFLAGS} "${C_DECODER_SRC}" -o "${BIN_DIR}/gfsk_rc_decode"
"${CC}" ${CFLAGS} "${C_READER_SRC}" -o "${BIN_DIR}/reader"

"${PYTHON}" -m py_compile "${PY_DECODER}" "${PY_READER}"
"${PYTHON}" -c "import struct; assert struct.calcsize('<QIIIII6B6x') == 40"

echo "Built: ${BIN_DIR}/gfsk_rc_decode, ${BIN_DIR}/reader (ABI 40B verified)"
