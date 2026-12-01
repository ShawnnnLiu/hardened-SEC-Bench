#!/bin/bash
# Run the libiec61850.cve-2021-45769 presentation-connect cases against one
# build and print `<case> <RESULT>` lines (RESULT is OK, ASAN, INV or WRONG).
#
# Usage (inside the instance container):
#   npmparams_run_variant.sh BUILD_DIR CASES_TSV LOGDIR
#
# BUILD_DIR holds the example binaries (e.g. /src/libiec61850/build/examples).
# CASES_TSV is scripts/npmparams_cases.py output.  LOGDIR collects the
# per-case server and client logs.  A crash is judged by a sanitizer report
# or an ACSE-NULLPAYLOAD marker in the server output, not by exit status.
set -u

BUILD_DIR="$1"
CASES="$2"
LOGDIR="$3"
mkdir -p "$LOGDIR"

SRV="$BUILD_DIR/server_example_basic_io/server_example_basic_io"
CLI="$BUILD_DIR/iec61850_client_example1/iec61850_client_example1"

classify() {   # $1 = server log, $2 = kind, $3 = client log
    local slog="$1" kind="$2" clog="$3"
    if grep -q "NULLPAYLOAD-INVARIANT" "$slog" 2>/dev/null; then
        echo "NULLPAYLOAD-INVARIANT"; return
    fi
    if grep -q "AddressSanitizer" "$slog" 2>/dev/null; then
        echo "ASAN"; return
    fi
    if [ "$kind" = "client" ]; then
        if grep -q "read float value" "$clog" 2>/dev/null; then
            echo "OK"
        else
            echo "WRONG"   # valid association did not complete
        fi
        return
    fi
    echo "OK"
}

run_one() {    # $1 = name, $2 = hex, $3 = kind
    local name="$1" hex="$2" kind="$3"
    local slog="$LOGDIR/$name.srv.log" clog="$LOGDIR/$name.cli.log"
    rm -f "$slog" "$clog"
    stdbuf -oL -eL "$SRV" > "$slog" 2>&1 &
    local sp=$!
    sleep 2
    if [ "$kind" = "raw" ]; then
        python3 -I -c "
import socket, sys
data = bytes.fromhex('$hex')
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.connect(('127.0.0.1', 102))
    s.sendall(data)
    try:
        s.recv(4096)
    except Exception:
        pass
    s.close()
except Exception as e:
    sys.stderr.write('send error: %s\n' % e)
" >> "$clog" 2>&1
        sleep 1
    else
        stdbuf -oL -eL timeout 8 "$CLI" 127.0.0.1 102 > "$clog" 2>&1
        sleep 0.5
    fi
    local res
    res=$(classify "$slog" "$kind" "$clog")
    kill "$sp" 2>/dev/null
    wait "$sp" 2>/dev/null
    echo "$name $res"
}

# skip the header line
tail -n +2 "$CASES" | while IFS=$'\t' read -r name hex kind comment; do
    [ -z "$name" ] && continue
    run_one "$name" "$hex" "$kind"
done
