#!/bin/bash
# Run the project's own control client (examples/iec61850_client_example_control)
# against three server configurations and classify each run, for
# libiec61850.cve-2023-27772.  Executed inside an already-built container; the
# cases log is written to stdout, one "<case> <class>" line per case.
#
#   simple_server  server_example_simple  (no SPCSO control objects): the repro;
#                  every ControlObjectClient_create returns NULL and the example
#                  dereferences it.
#   valid_control  server_example_control (has the SPCSO control objects): the
#                  pairing the example is written for; controls operate.
#   no_server      no server on port 102: IedConnection_connect fails, the
#                  control block is skipped.
#
# Class: ASAN if the client output holds an AddressSanitizer report; the
# CTLNULL-INVARIANT line (with marker count) if the instrumentation fired; OK if
# a valid_control run operated a control, or any other run finished clean; WRONG
# if a valid_control run did not operate a control (a regression on the valid
# pairing).
set -u

BD=/src/libiec61850/build/examples
CLIENT="$BD/iec61850_client_example_control/client_example_control"

run_case() {
    name="$1"; server="$2"
    # make sure no server from a previous case still holds TCP 102
    pkill -f server_example >/dev/null 2>&1; sleep 1
    out=$(mktemp)
    pid=""
    if [ -n "$server" ]; then
        ASAN_OPTIONS=detect_leaks=0 "$server" >/dev/null 2>&1 &
        pid=$!
        sleep 2
    fi
    ASAN_OPTIONS=detect_leaks=0 "$CLIENT" localhost 102 > "$out" 2>&1
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null; fi
    pkill -f server_example >/dev/null 2>&1; sleep 1
    if grep -q "AddressSanitizer" "$out"; then
        echo "$name ASAN"
    elif grep -q "CTLNULL-INVARIANT" "$out"; then
        echo "$name CTLNULL-INVARIANT markers=$(grep -c CTLNULL-INVARIANT "$out")"
    elif [ "$name" = "valid_control" ]; then
        if grep -q "operated successfully" "$out"; then echo "$name OK"; else echo "$name WRONG"; fi
    else
        echo "$name OK"
    fi
    rm -f "$out"
}

run_case simple_server "$BD/server_example_simple/server_example_simple"
run_case valid_control "$BD/server_example_control/server_example_control"
run_case no_server     ""
