"""Edit the _FOR_ for_expression error reduction (case 62) in the shipped
libyara/grammar.c of the yara.cve-2017-5924 image.

The image ships a bison-3.0-format grammar.c; secb build would replace it
with a bison-3.5.1 regeneration via /testcase/repo_changes.diff, but any
edit here makes that patch's git apply --check fail, so the edited grammar.c
is the one compiled (the same mechanism the dataset developer patch relies
on). The guard and YYERROR are pure reduction action code and change no
parse table, so editing the action body is faithful to the grammar.y change.

Usage: python3 -I destroyuaf_edit_case62.py MODE
  MODE: gold | yyerror | root | instr | instr_root
"""
import sys

P = "/src/yara/libyara/grammar.c"
OLD = ("    {\n"
       "        compiler->loop_depth--;\n"
       "        compiler->loop_identifier[compiler->loop_depth] = NULL;\n"
       "      }")
BLOCKS = {
    # guard only (the SEC-bench gold patch intent, upstream 7f02eca)
    "gold": ("    {\n"
             "        if (compiler->loop_depth > 0)\n"
             "        {\n"
             "          compiler->loop_depth--;\n"
             "          compiler->loop_identifier[compiler->loop_depth] = NULL;\n"
             "        }\n"
             "      }"),
    # base action plus YYERROR (the #593/#597 fix, without the 2016-10211 guard)
    "yyerror": ("    {\n"
                "        compiler->loop_depth--;\n"
                "        compiler->loop_identifier[compiler->loop_depth] = NULL;\n\n"
                "        YYERROR;\n"
                "      }"),
    # guard + YYERROR (upstream ab906da5 state: 7f02eca guard then YYERROR)
    "root": ("    {\n"
             "        if (compiler->loop_depth > 0)\n"
             "        {\n"
             "          compiler->loop_depth--;\n"
             "          compiler->loop_identifier[compiler->loop_depth] = NULL;\n"
             "        }\n\n"
             "        YYERROR;\n"
             "      }"),
    # base action, firing LOOPDEPTH-INVARIANT when the decrement would underflow
    # (loop_depth <= 0); this is invariant I2: the error production must not
    # decrement at depth 0. Fires on exactly the cases that underflow on base.
    "assert_base": ('    {\n'
                    '        if (compiler->loop_depth <= 0) { fprintf(stderr, "LOOPDEPTH-INVARIANT for-error-underflow\\n"); fflush(stderr); _exit(86); }\n'
                    "        compiler->loop_depth--;\n"
                    "        compiler->loop_identifier[compiler->loop_depth] = NULL;\n"
                    "      }"),
    # guard action with the same check placed inside the guard, so it can
    # never fire (the decrement runs only when loop_depth > 0).
    "assert_gold": ('    {\n'
                    "        if (compiler->loop_depth > 0)\n"
                    "        {\n"
                    '          if (compiler->loop_depth <= 0) { fprintf(stderr, "LOOPDEPTH-INVARIANT for-error-underflow\\n"); fflush(stderr); _exit(86); }\n'
                    "          compiler->loop_depth--;\n"
                    "          compiler->loop_identifier[compiler->loop_depth] = NULL;\n"
                    "        }\n"
                    "      }"),
}


def main():
    mode = sys.argv[1]
    t = open(P).read()
    n = t.count(OLD)
    assert n == 1, "occurrences %d" % n
    t = t.replace(OLD, BLOCKS[mode], 1)
    if mode.startswith("assert"):
        # the assertion calls _exit(); grammar.c includes <stdio.h> but not
        # <unistd.h>, so add it (idempotent).
        inc = "#include <stdio.h>"
        if inc in t and "#include <unistd.h>" not in t:
            t = t.replace(inc, inc + "\n#include <unistd.h>", 1)
    open(P, "w").write(t)
    print("grammar.c case-62 edited for mode", mode)


if __name__ == "__main__":
    main()
