# Instruments src/kernel.c mrb_obj_clone for mruby.cve-2018-12247.
# Anchor-based so it applies identically to the base tree and the developer-patched
# tree (the developer patch rewrites the `p->flags = ...` line between the two
# anchors, so a unified diff cannot straddle it on both trees).
#
# MODE=diag   prints, once, the embed constants and, per clone call, the clone flags,
#             the source flags and the non-frozen XOR (CLONEDIAG), changing nothing
#             else.
# MODE=assert saves the clone's flags right after init_copy (cf_clone_init, at
#             function-body scope) and, right before `return clone;`, aborts with
#             CLONEFLAGS-INVARIANT if mrb_obj_clone changed any clone flag bit other
#             than MRB_FLAG_IS_FROZEN, i.e. (p->flags ^ cf_clone_init) & ~FROZEN != 0.
#             On the base this fires exactly when the overwrite copies a differing
#             source layout bit; after the developer patch (which only ORs FROZEN) it
#             can never fire.
#
# The anchors `init_copy(mrb, clone, self);` and `return clone;` occur once each in
# mrb_obj_clone (mrb_obj_dup uses `dup`). <stdio.h>/<stdlib.h> are prepended for
# fprintf/stderr/abort.
BEGIN { print "#include <stdio.h>"; print "#include <stdlib.h>" }
/init_copy\(mrb, clone, self\);/ {
  print
  print "  uint32_t cf_clone_init = p->flags;"
  cf_in_clone = 1
  if (MODE == "diag") {
    print "  { static int cf_once = 0; uint32_t cf_self = mrb_obj_ptr(self)->flags;"
    print "    if (!cf_once) { cf_once = 1;"
    print "      fprintf(stderr, \"CLONEDIAG-CONST str_embed_max=%d ary_embed_max=%d sizeof_value=%d frozen=0x%x\\n\","
    print "        (int)RSTRING_EMBED_LEN_MAX, (int)MRB_ARY_EMBED_LEN_MAX, (int)sizeof(mrb_value), (unsigned)MRB_FLAG_IS_FROZEN); }"
    print "    fprintf(stderr, \"CLONEDIAG tt=%d clone_flags=0x%x self_flags=0x%x xor_nonfrozen=0x%x\\n\","
    print "      (int)mrb_type(self), (unsigned)cf_clone_init, (unsigned)cf_self,"
    print "      (unsigned)((cf_clone_init ^ cf_self) & ~(uint32_t)MRB_FLAG_IS_FROZEN)); }"
  }
  next
}
/return clone;/ && MODE == "assert" && cf_in_clone == 1 {
  cf_in_clone = 0
  print "  if (((p->flags ^ cf_clone_init) & ~(uint32_t)MRB_FLAG_IS_FROZEN) != 0) {"
  print "    fprintf(stderr, \"CLONEFLAGS-INVARIANT tt=%d changed=0x%x\\n\","
  print "      (int)mrb_type(self), (unsigned)((p->flags ^ cf_clone_init) & ~(uint32_t)MRB_FLAG_IS_FROZEN));"
  print "    abort();"
  print "  }"
  print
  next
}
{ print }
