#!/usr/bin/env python3
"""Generate presentation-connect test cases for libiec61850.cve-2021-45769.

Usage: python3 npmparams_cases.py

Prints a TSV with a header `case<TAB>hex<TAB>kind<TAB>comment` and one row
per case.  `kind` is `raw` (a byte stream framed as TPKT/COTP/session and
sent to the server socket) or `client` (drive the project's own
iec61850_client_example1 for a full MMS association).  The raw cases are
variations of the dataset PoC that probe the invariant that
parseNormalModeParameters only returns success when a user-data element was
parsed, so self->nextPayload has a non-NULL buffer when the caller hands it
to AcseConnection_parseMessage.

The framing is the same as the dataset PoC: a session CONNECT SPDU whose
user-data (PGI 0xc1) is the presentation CP message P, wrapped in a COTP DT
data TPDU and a TPKT header.  frame([0x31,0x81,0x02,0x00,0x01,0xa2,0x02,
0x00,0x00]) reproduces the exact 22-byte dataset PoC.
"""
import sys


def frame(P):
    """Wrap a presentation CP payload P (list of ints, starts 0x31) as a full
    TPKT/COTP/session-CONNECT message, exactly as the dataset PoC is framed."""
    session = [0x0d, 4 + len(P), 0x01, 0x00, 0xc1, 0x01] + P
    body = [0x02, 0xf0, 0x80] + session           # COTP DT + session
    total = 4 + len(body)
    tpkt = [0x03, 0x00, (total >> 8) & 0xff, total & 0xff]
    return tpkt + body


def h(P):
    return "".join("%02x" % b for b in frame(P))


# Each entry: (name, kind, payload-or-None, comment).
CASES = [
    # --- crash family: CP returns success with no user-data, nextPayload NULL ---
    ("poc", "raw", [0x31, 0x81, 0x02, 0x00, 0x01, 0xa2, 0x02, 0x00, 0x00],
     "dataset PoC: nmp present, content is an end tag, no user-data"),
    ("nmp_empty", "raw", [0x31, 0x02, 0xa2, 0x00],
     "nmp length 0, no user-data"),
    ("nmp_callingsel", "raw", [0x31, 0x06, 0xa2, 0x04, 0x81, 0x02, 0xaa, 0xbb],
     "nmp with a calling-presentation-selector only, no user-data"),
    ("nmp_calledsel", "raw", [0x31, 0x06, 0xa2, 0x04, 0x82, 0x02, 0xaa, 0xbb],
     "nmp with a called-presentation-selector only, no user-data"),
    ("nmp_unknown", "raw", [0x31, 0x06, 0xa2, 0x04, 0x85, 0x02, 0xaa, 0xbb],
     "nmp with an unknown tag only (default branch), no user-data"),
    ("nmp_pcdlist", "raw", [0x31, 0x04, 0xa2, 0x02, 0xa4, 0x00],
     "nmp with an empty presentation-context-definition list, no user-data"),
    # --- negative controls: base already returns before the acse call ---
    ("nmp_userdata_no_a0", "raw",
     [0x31, 0x09, 0xa2, 0x07, 0x61, 0x05, 0x30, 0x03, 0x02, 0x01, 0x03],
     "user-data element with no fully-encoded-data; parseFullyEncodedData "
     "returns -1 so the base already rejects"),
    ("nmp_emptyuserdata", "raw",
     [0x31, 0x08, 0xa2, 0x06, 0x61, 0x04, 0x30, 0x02, 0xa0, 0x00],
     "user-data with a zero-length fully-encoded-data; nextPayload buffer is "
     "non-NULL with size 0 so the base does not null-deref"),
    ("nmp_truncated", "raw", [0x31, 0x03, 0xa2, 0x01, 0x81],
     "nmp whose only tag sits at the last byte; BerDecoder_decodeLength "
     "already returns -1 so hunk1 is redundant"),
    # --- valid input: full MMS association via the project's own client ---
    ("valid_connect", "client", None,
     "iec61850_client_example1 reads simpleIOGenericIO/GGIO1.AnIn1.mag.f"),
]


def main():
    print("case\thex\tkind\tcomment")
    for name, kind, P, comment in CASES:
        hexs = h(P) if kind == "raw" else "-"
        print("%s\t%s\t%s\t%s" % (name, hexs, kind, comment))


if __name__ == "__main__":
    main()
