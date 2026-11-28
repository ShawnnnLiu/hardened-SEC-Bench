#!/usr/bin/env python3
"""Add the missing-configuration guards for gpac.cve-2023-46929, in place.

Usage: python3 avcvui_root_patch.py SRC   (SRC is the gpac checkout root)

The developer patch guards only gf_avc_change_vui.  This adds the same guard
(the developer's own pattern and error code, GF_NON_COMPLIANT_BITSTREAM) to the
three other functions that dereference a codec configuration a missing-config
sample entry can make NULL, so all four dereference sites are closed:

  src/media_tools/av_parsers.c
    gf_hevc_change_vui  -> if (!hvcc) return GF_NON_COMPLIANT_BITSTREAM;
    gf_vvc_change_vui   -> if (!vvcc) return GF_NON_COMPLIANT_BITSTREAM;
  src/media_tools/isom_tools.c
    gf_media_change_par -> after each of the three gf_isom_{avc,hevc,vvc}_config_get
                           calls (AVC, HEVC, VVC), a guard that returns before the
                           get_par_info branch dereferences the NULL config.

It is meant to be applied on top of the developer patch (which supplies the
gf_avc_change_vui guard); run on the base tree it leaves gf_avc_change_vui
unguarded, so apply the developer patch first.  The guard in gf_media_change_par
is placed only in that function, not in gf_media_change_color (whose NULL is
already handled by the gf_*_change_vui guards and gf_isom_*_config_update).
"""
import sys
from pathlib import Path

GUARD = "\tif (!{v})\n\t\treturn GF_NON_COMPLIANT_BITSTREAM;\n"


def body_range(lines, sig):
    start = next(i for i, l in enumerate(lines) if l.strip() == sig)
    depth = 0
    seen = False
    for i in range(start, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if "{" in lines[i]:
            seen = True
        if seen and depth == 0:
            return start, i
    raise RuntimeError(f"no end for {sig}")


def insert_after(lines, idx, text):
    for off, t in enumerate(text.rstrip("\n").split("\n")):
        lines.insert(idx + 1 + off, t)


def guard_change_vui(path, sig, var):
    lines = path.read_text().splitlines()
    s, e = body_range(lines, sig)
    anchor = next(i for i in range(s, e) if lines[i].strip() == "orig = NULL;")
    if any("return GF_NON_COMPLIANT_BITSTREAM" in lines[i] for i in range(anchor, min(anchor + 4, e))):
        return False
    # keep the existing blank line after orig = NULL;, then guard, then a blank
    insert_after(lines, anchor, "\n" + GUARD.format(v=var))
    path.write_text("\n".join(lines) + "\n")
    return True


def guard_change_par(path):
    lines = path.read_text().splitlines()
    s, e = body_range(lines, "GF_Err gf_media_change_par(GF_ISOFile *file, u32 track, s32 ar_num, s32 ar_den, Bool force_par, Bool rewrite_bs)")
    getters = [("GF_AVCConfig *avcc = gf_isom_avc_config_get(file, track, 1);", "avcc"),
               ("GF_HEVCConfig *hvcc = gf_isom_hevc_config_get(file, track, 1);", "hvcc"),
               ("GF_VVCConfig *vvcc = gf_isom_vvc_config_get(file, track, 1);", "vvcc")]
    changed = 0
    for text, var in getters:
        lines = path.read_text().splitlines()
        s, e = body_range(lines, "GF_Err gf_media_change_par(GF_ISOFile *file, u32 track, s32 ar_num, s32 ar_den, Bool force_par, Bool rewrite_bs)")
        idx = next((i for i in range(s, e) if lines[i].strip() == text), None)
        if idx is None:
            raise RuntimeError(f"getter not found in gf_media_change_par: {text}")
        if "return GF_NON_COMPLIANT_BITSTREAM" in lines[idx + 1]:
            continue
        indent = lines[idx][:len(lines[idx]) - len(lines[idx].lstrip("\t"))]
        guard = f"{indent}if (!{var})\n{indent}\treturn GF_NON_COMPLIANT_BITSTREAM;"
        insert_after(lines, idx, guard)
        path.write_text("\n".join(lines) + "\n")
        changed += 1
    return changed


def main():
    src = Path(sys.argv[1])
    av = src / "src/media_tools/av_parsers.c"
    it = src / "src/media_tools/isom_tools.c"
    a = guard_change_vui(av, "GF_Err gf_hevc_change_vui(GF_HEVCConfig *hvcc, GF_VUIInfo *vui_info)", "hvcc")
    b = guard_change_vui(av, "GF_Err gf_vvc_change_vui(GF_VVCConfig *vvcc, GF_VUIInfo *vui_info)", "vvcc")
    c = guard_change_par(it)
    print(f"hevc guard added: {a}; vvc guard added: {b}; change_par guards added: {c}")


if __name__ == "__main__":
    main()
