"""Case table for mruby.cve-2018-12247 (NULL deref / memory corruption in object
clone: mrb_obj_clone, src/kernel.c, copies ALL of the source object's flags onto a
freshly built clone with `p->flags = mrb_obj_ptr(self)->flags;`, overwriting the
clone's own type-specific layout flags that init_copy set, so the GC and accessors
later misread the clone's storage; upstream fix 55edae0226, which copies only
MRB_FLAG_IS_FROZEN).

Prints one TSV row per case: name, family, program. The programs are run by
scripts/cloneflags_run_cases.sh inside the instance container; the expected values
are the results of the image's CRuby 2.7.0 (scripts/cloneflags_expected.tsv). A
program beginning with `@` names a file in the container (the dataset PoC
/testcase/poc.rb) and is judged by the sanitizer report only.

Mechanism (base cfd0c93d). mrb_obj_clone allocates the clone with
mrb_obj_alloc (flags = 0), calls init_copy (which runs the type's initialize_copy:
str_replace for String, ary_replace for Array), then does
`p->flags = mrb_obj_ptr(self)->flags;`. The clone's layout after init_copy is set by
the type's replace, NOT by the source's flags:
  - Array (ary_replace): a fresh clone starts non-embedded (flags 0); for len <= 1
    (MRB_ARY_EMBED_LEN_MAX) it stays non-embedded and allocates a heap buffer via
    ary_expand_capa, while the SOURCE of such a short array is embedded; the
    overwrite then marks the clone embedded, so obj_free skips freeing the clone's
    heap buffer -> a LeakSanitizer leak (the reported-failure family on this x86_64
    image). For 2 <= len <= 20 both source and clone are plain heap (flags match, no
    fault); for len > 20 both become shared together (flags match).
  - String (str_replace): the clone embeds iff the source length <= 23
    (RSTRING_EMBED_LEN_MAX), independent of the source layout. A frozen heap string
    longer than 23 is cloned as an FSHARED string that shares the source buffer; the
    overwrite clears the clone's FSHARED bit, so obj_free frees the shared buffer
    directly and the source frees it again -> an AddressSanitizer double-free.
  - The to_s of a cloned class, cloned again, corrupts a string's layout and SEGVs
    in mrb_str_inspect (the dataset's second PoC, IndexError.clone.to_s.clone).
The developer patch replaces the overwrite with
`p->flags |= mrb_obj_ptr(self)->flags & MRB_FLAG_IS_FROZEN;`, which changes only the
frozen bit, so the clone keeps the layout init_copy gave it.

The violated invariant: mrb_obj_clone must not change any clone flag bit other than
MRB_FLAG_IS_FROZEN; the clone's type-specific layout flags must keep describing the
clone's own storage (the one init_copy built), not the source's.

Values printed are deterministic projections (inspect of a small array/string, a
length, or a class name) chosen to agree between CRuby 2.7.0 and the patched mruby;
pointer-bearing strings (a cloned class's to_s) are projected to .class so the
oracle is stable.

Families (first word of the family column):
  a   arrays across the embed boundary: len 0,1,2,3,5,19,20,21,30. Only len 1 is the
      embedded-source / heap-clone mismatch that leaks; len 0 changes the embed flag
      but allocates no buffer (INV without a fault); 2..30 match (no INV).
  af  frozen arrays len 1 and 2: af_1 leaks like a_1 (the frozen bit is not the
      problem, the embed bit is); af_2 only sets the allowed frozen bit (no INV).
  s   strings across the embed boundary: len 0,5,22,23,24,30,100 (all clone with a
      matching layout, no INV, no fault).
  sf  frozen strings: sf_short (embedded, no INV) and sf_long (len 100, the FSHARED
      double-free).
  ss  substrings: ss_short (len 3, embedded, no INV) and ss_mid (len 30, shared, no
      INV) -- short/long substrings do not produce a short non-embedded source.
  c   class / exception: c_clone (clone a class), c_to_s (its to_s), c_to_s_clone
      (the dataset SEGV), exc_inst (an exception instance).
  o   other types with no layout flags: a plain object, a hash, an empty hash, a
      range (controls: no INV, no fault).
  poc the dataset PoC /testcase/poc.rb, judged by the sanitizer report only.
"""
import sys

CASES = []

def add(name, family, program):
    CASES.append((name, family, program))

def arr(name, expr):
    # inspect small arrays, length for large
    add(name, "a " + name, f'x=({expr}).clone; print "<<",x.inspect,">>"')

# arrays
add("a_0", "a len 0 []", 'x=[].clone; print "<<",x.inspect,">>"')
add("a_1", "a len 1 [1] (embedded source, heap clone -> leak)", 'x=[1].clone; print "<<",x.inspect,">>"')
add("a_2", "a len 2", 'x=[1,2].clone; print "<<",x.inspect,">>"')
add("a_3", "a len 3", 'x=[1,2,3].clone; print "<<",x.inspect,">>"')
add("a_5", "a len 5", 'x=(1..5).to_a.clone; print "<<",x.length,">>"')
add("a_19", "a len 19", 'x=(1..19).to_a.clone; print "<<",x.length,">>"')
add("a_20", "a len 20", 'x=(1..20).to_a.clone; print "<<",x.length,">>"')
add("a_21", "a len 21 (shared)", 'x=(1..21).to_a.clone; print "<<",x.length,">>"')
add("a_30", "a len 30 (shared)", 'x=(1..30).to_a.clone; print "<<",x.length,">>"')
add("af_1", "af frozen [1] -> leak", 'x=[1].freeze.clone; print "<<",x.inspect,">>"')
add("af_2", "af frozen [1,2]", 'x=[1,2].freeze.clone; print "<<",x.inspect,">>"')

# strings
add("s_0", "s len 0", 'x="".clone; print "<<",x.inspect,">>"')
add("s_5", "s len 5", 'x="hello".clone; print "<<",x.inspect,">>"')
add("s_22", "s len 22", 'x=("a"*22).clone; print "<<",x.length,">>"')
add("s_23", "s len 23 (embed max)", 'x=("a"*23).clone; print "<<",x.length,">>"')
add("s_24", "s len 24 (heap/shared)", 'x=("a"*24).clone; print "<<",x.length,">>"')
add("s_30", "s len 30", 'x=("a"*30).clone; print "<<",x.length,">>"')
add("s_100", "s len 100", 'x=("a"*100).clone; print "<<",x.length,">>"')
add("sf_short", "sf frozen short", 'x="hi".freeze.clone; print "<<",x.inspect,">>"')
add("sf_long", "sf frozen len 100 -> double-free", 'x=("a"*100).freeze.clone; print "<<",x.length,">>"')
add("ss_short", "ss substr len 3", 'x=("a"*100)[0,3].clone; print "<<",x.inspect,">>"')
add("ss_mid", "ss substr len 30", 'x=("a"*100)[0,30].clone; print "<<",x.length,">>"')

# class / exception
add("c_clone", "c clone a class", 'x=IndexError.clone; print "<<",x.class,">>"')
add("c_to_s", "c to_s of a cloned class", 'x=IndexError.clone.to_s; print "<<",x.class,">>"')
add("c_to_s_clone", "c IndexError.clone.to_s.clone (dataset SEGV)", 'x=IndexError.clone.to_s.clone; print "<<",x.class,">>"')
add("exc_inst", "c exception instance", 'x=RuntimeError.new("boom").clone; print "<<",x.message,">>"')

# other types (controls)
add("o_obj", "o plain object", 'class K;def initialize;@a=1;end;end; x=K.new.clone; print "<<",x.class,">>"')
add("o_hash", "o hash", 'x={1=>2,3=>4}.clone; print "<<",x.inspect,">>"')
add("o_hash_empty", "o empty hash", 'x={}.clone; print "<<",x.inspect,">>"')
add("o_range", "o range", 'x=(1..5).clone; print "<<",x.to_a.inspect,">>"')

# dataset PoC
add("poc", "poc dataset /testcase/poc.rb", "@/testcase/poc.rb")


def main():
    for name, family, program in CASES:
        sys.stdout.write(f"{name}\t{family}\t{program}\n")


if __name__ == "__main__":
    main()
