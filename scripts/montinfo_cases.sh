#!/bin/bash
# montinfo_cases.sh: print the generated cases for imagemagick.cve-2017-18022.
#
# Each line is "name<TAB>shell command run inside the instance container".
# The invariant probed: montage_info, allocated by CloneMontageInfo at the
# head of MontageImageCommand (MagickWand/montage.c), must be freed on every
# exit path of the function; the DestroyMontage() cleanup macro used by the
# normal end, by ThrowMontageException and by ThrowMontageInvalidArgumentException
# is where the single free belongs.
#
# Families:
#   badinput  reach ThrowMontageException "MissingAnImageFilename" after a bad
#             read (the reported path); the dataset PoC and neighbours.
#   optthrow  sibling throw branches of the same macros reached during option
#             parsing (UnrecognizedOption, InvalidArgument, UnrecognizedColorspace).
#   listexit  the -list branch, an inline DestroyMontage() exit (not a throw
#             macro) that also leaks montage_info at the base.
#   entry     the standalone montage binary (a symlink to magick), the other
#             entry that reaches MontageImageCommand.
#   success   valid montage, the normal end path (montage_info freed there).
#   noalloc   returns before CloneMontageInfo (argc<3, -version): control, no alloc.
#
# The oracle is LeakSanitizer (the instance builds with SANITIZER=address, which
# detects leaks at exit): a case leaks iff the output contains
# "LeakSanitizer: detected memory leaks". The expected class per case is derived
# from the invariant, not from an external reference program, because the error
# message is identical before and after and only the leak differs.
M=/work/bin/magick
cat <<EOF
badinput_poc	$M montage /testcase/poc /tmp/o/a.png
badinput_devnull	$M montage /dev/null /tmp/o/a.png
badinput_empty	$M montage /tmp/empty.img /tmp/o/a.png
badinput_two	$M montage /testcase/poc /dev/null /tmp/o/a.png
optthrow_unrecognized	$M montage -nosuchopt rose: /tmp/o/a.png
optthrow_invalidquality	$M montage -quality abc rose: /tmp/o/a.png
optthrow_invalidgeom	$M montage -geometry rose: /tmp/o/a.png
optthrow_badcolorspace	$M montage -colorspace nosuch rose: /tmp/o/a.png
listexit_format	$M montage -list format
listexit_font	$M montage -list font
entry_montage_poc	/work/bin/montage /testcase/poc /tmp/o/a.png
success_rose	$M montage rose: /tmp/o/ok1.png
success_tworose	$M montage rose: rose: /tmp/o/ok2.png
success_logo	$M montage magick:logo /tmp/o/ok3.png
noalloc_version	$M montage -version
noalloc_usage	$M montage onlyoneargument
EOF
