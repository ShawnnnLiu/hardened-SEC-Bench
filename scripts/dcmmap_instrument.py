import re
f="coders/dcm.c"; s=open(f).read().split("\n")
out=[]
for line in s:
    m=re.match(r"^(\s*)(redmap|greenmap|bluemap)=\(int \*\) AcquireQuantumMemory\(\(size_t\) colors,$", line)
    if m:
        ind,var=m.group(1),m.group(2)
        out.append(f"{ind}if ({var} != (int *) NULL)")
        out.append(f'{ind}  (void) fprintf(stderr,"DCMMAP-INVARIANT {var} live at realloc\\n");')
    out.append(line)
open(f,"w").write("\n".join(out))
print("instrumented")
