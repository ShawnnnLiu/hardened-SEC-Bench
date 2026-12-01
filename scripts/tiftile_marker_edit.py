"""Insert the TILE-INVARIANT marker (and TILEINFO logging) into tiff.c for
imagemagick.cve-2022-1115 (topic prefix tiftile_).
Usage: python3 scripts/tiftile_marker_edit.py base|dev|root  (run inside a
container; edits /src/imagemagick/coders/tiff.c). base keeps the vulnerable
size line, dev applies the 4x line, root applies the GetQuantumExtent+pad
line; all three add the marker that prints TILE-INVARIANT when the tile
import would read past the buffer.
"""
import sys
mode=sys.argv[1]  # base | dev | root
f='/src/imagemagick/coders/tiff.c'
s=open(f).read()
old='        extent=MagickMax(rows*TIFFTileRowSize(tiff),TIFFTileSize(tiff));\n'
assert s.count(old)==1
if mode=='dev':
    s=s.replace(old,'        extent=4*MagickMax(rows*TIFFTileRowSize(tiff),TIFFTileSize(tiff));\n')
elif mode=='root':
    s=s.replace(old,'        extent=MagickMax((size_t) rows*MagickMax((size_t) TIFFTileRowSize(tiff),\n          (size_t) GetQuantumExtent(image,quantum_info,quantum_type)+\n          (size_t) image->columns*quantum_info->pad),(size_t) TIFFTileSize(tiff));\n')
memset='        (void) memset(tile_pixels,0,extent*sizeof(*tile_pixels));\n'
assert s.count(memset)==1
info='        fprintf(stderr,"TILEINFO cols=%u rows=%u imgcols=%lu imgrows=%lu spp=%d bps=%d qdepth=%lu qpad=%lu trowsz=%lu tsize=%lu extent=%lu qtype=%d\\n",(unsigned int)columns,(unsigned int)rows,(unsigned long)image->columns,(unsigned long)image->rows,(int)samples_per_pixel,(int)bits_per_sample,(unsigned long)quantum_info->depth,(unsigned long)quantum_info->pad,(unsigned long)TIFFTileRowSize(tiff),(unsigned long)TIFFTileSize(tiff),(unsigned long)extent,(int)quantum_type);\n'
s=s.replace(memset, memset+info)
imp='                (void) ImportQuantumPixels(image,(CacheView *) NULL,\n'
assert s.count(imp)==1
marker='                { size_t _ppx=(size_t)GetQuantumExtent(image,quantum_info,quantum_type)/(image->columns?(size_t)image->columns:1)+(size_t)quantum_info->pad; size_t _need=(size_t)columns_remaining*_ppx; size_t _off=(size_t)(p-tile_pixels); if(_off+_need>extent) fprintf(stderr,"TILE-INVARIANT off=%lu ppx=%lu need=%lu end=%lu extent=%lu cr=%lu qtype=%d\\n",(unsigned long)_off,(unsigned long)_ppx,(unsigned long)_need,(unsigned long)(_off+_need),(unsigned long)extent,(unsigned long)columns_remaining,(int)quantum_type); }\n'
s=s.replace(imp, marker+imp)
open(f,'w').write(s)
print("marker edit mode=%s applied"%mode)
