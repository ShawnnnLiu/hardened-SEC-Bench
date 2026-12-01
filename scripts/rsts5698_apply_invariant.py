#!/usr/bin/env python3
"""Insert the CVE-2018-5698 timestamp-over-read invariant check.

Usage: python3 rsts5698_apply_invariant.py FILE

FILE is src/stata/readstat_dta_parse_timestamp.c (base or developer-patched).
The invariant the developer patch restores is: the error-message format must
read within the len-byte view the parser hands dta_parse_timestamp, i.e. it
must not depend on a NUL terminator the buffer is not guaranteed to carry.

The check is inserted immediately before the `snprintf(ctx->error_buf, ...
"Invalid timestamp string ...` line.  It reads the format actually on that
line: `%*s` (a field width) makes printf read the whole C string, so the
read exceeds len exactly when data[0..len-1] holds no NUL; `%.*s` (a
precision) bounds the read to len, so the invariant always holds.  The
inserter sets a `bounded` constant from the format on the line, so the same
template fires on the base tree and never fires on the patched tree, which
is the before/after separation the invariant requires.  When the read would
exceed len the check prints RSTS-INVARIANT and aborts before the snprintf.
"""
import sys
from pathlib import Path

PREFIX = 'snprintf(ctx->error_buf, sizeof(ctx->error_buf), "Invalid timestamp string'
TEMPLATE = '''\
            {{
                extern void abort(void);
                int _bounded = {bounded}; /* %.*s bounds the read to len; %*s does not */
                size_t _rz; int _rnul = 0;
                for (_rz = 0; _rz < (size_t)len; _rz++) {{ if (data[_rz] == '\\0') {{ _rnul = 1; break; }} }}
                if (!_bounded && !_rnul) {{
                    fprintf(stderr, "RSTS-INVARIANT dta_parse_timestamp: error format reads past the %d-byte data view\\n", (int)len);
                    fflush(stderr); abort();
                }}
            }}
'''


def main():
    path = Path(sys.argv[1])
    lines = path.read_text().splitlines(keepends=True)
    out, done = [], False
    for ln in lines:
        if not done and PREFIX in ln:
            bounded = 1 if "%.*s" in ln else 0
            out.append(TEMPLATE.format(bounded=bounded))
            done = True
        out.append(ln)
    if not done:
        sys.exit(f"prefix not found in {path}")
    path.write_text("".join(out))
    print(f"inserted invariant check into {path} (bounded={'1' if done else '?'})")


if __name__ == "__main__":
    main()
