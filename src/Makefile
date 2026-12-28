THIS_MAKEFILE := $(realpath $(lastword $(MAKEFILE_LIST)))
SRCROOT := $(dir $(THIS_MAKEFILE))../
srcdir := $(dir $(THIS_MAKEFILE))

include $(SRCROOT)/config.mk
TRAP_SYSCALLS ?= $(realpath $(SRCROOT)/../trap-syscalls)
LIBSYSTRAP ?= $(TRAP_SYSCALLS)/libsystrap
LIBRUNT ?= $(realpath $(SRCROOT)/../librunt)
LIBALLOCS ?= $(realpath $(SRCROOT)/../liballocs)
# HACK around lazy expansion: something unsets LIBALLOCS later? FIXME
LIBALLOCS := $(LIBALLOCS)
LIBDLBIND ?= $(realpath $(SRCROOT)/../libdlbind)
ALLOCS_OUT := $(LIBALLOCS)/build/opt
LIBRUNT_OUT := $(LIBRUNT)/build/opt-$(shell uname -m)
LIBSYSTRAP_A := $(LIBSYSTRAP)/build/$(shell uname -m)/libsystrap.a
OBJCOPY ?= objcopy

default: libcrunch_preload.so libcrunch_preload.a libcrunch_stubs.so libcrunch_wrappers.o

#CFLAGS += -DLIBCRUNCH_WORDSIZE_BOUNDS 
# -DLIBCRUNCH_NO_SECONDARY_DERIVE_PATH
bounds_flags += $(shell cat $(SRCROOT)/frontend/c/lib/bounds-abi | \
  tr -s '[:space:]' ' ')
$(info Building libcrunch with bounds config: $(bounds_flags))
CFLAGS += $(bounds_flags)
# In the name of trying to be generic, the bounds-abi doesn't set
# the config for trap pointers. Instead it leaves this to the instrumentation.
# But when building libcrunch we pretend that trap pointers are always active.
CFLAGS += -DLIBCRUNCH_USING_TRAP_PTRS
libcrunch_preload.so: LDFLAGS += -Wl,--defsym,__libcrunch_bounds_abi_md5sum=0x$(shell cat $(SRCROOT)/frontend/c/lib/bounds-abi | md5sum | head -c16 )

# some of the CIL inline code cares about whether we're in the runtime...
# in the runtime it's not OK to emit references to uniqtypes, for uniquifying reasons
CFLAGS += -DIN_LIBCRUNCH
libcrunch.o: CFLAGS += -DIN_LIBRUNT_DSO

CFLAGS += -I$(LIBALLOCS)/include -I$(LIBALLOCS)/src -I$(LIBSYSTRAP)/include -I$(LIBRUNT)/include -I$(LIBDLBIND)/include -I$(LIBMALLOCHOOKS)/include -I$(LIBALLOCS)/contrib/liballocstool/include
LDFLAGS += -L$(LIBALLOCS)/lib -L$(LIBALLOCS)/libsystrap -fno-lto

#CFLAGS += -fkeep-inline-functions
CFLAGS += -std=gnu99 -g -fPIC -I../include
CFLAGS += -Werror=implicit-function-declaration -Werror=incompatible-pointer-types
#CFLAGS += -Wall -Wextra -Wno-unused-parameter
# debugging version
ifneq ($(DEBUG),)
CFLAGS += -O0 -fno-lto -DDEBUG
else
# experiment to see what's faster -- plain old -O4 -flto seems marginally faster than with -Os
#CFLAGS += -O4 -flto -DNDEBUG
#CFLAGS += -Os -flto -DNDEBUG
CFLAGS += -O3 -fno-lto -ffat-lto-objects -DNDEBUG
FINAL_LDFLAGS += -O4 -fno-lto -Bsymbolic -Wl,-O2
endif
#CFLAGS += -O0 

CXXFLAGS := $(filter-out -std=%,$(CFLAGS)) -std=c++11

C_SRC := $(wildcard *.c)
CC_SRC := $(wildcard *.cc)

# Don't use crunchcc to compile libcrunch!
# if CC is crunchcc, unset it
ifeq ($(notdir $(CC)),crunchcc)
export CC := cc
endif

ifeq ($(USE_FAKE_LIBUNWIND),)
CFLAGS += -DUSE_REAL_LIBUNWIND
LIBUNWIND_LDLIBS := -lunwind -lunwind-$(shell uname -m)
else
CFLAGS += -fno-omit-frame-pointer
LIBUNWIND_LDLIBS :=
endif

# until binutils bug 13600 is fixed, gold is the linker we need
LDFLAGS += -fuse-ld=gold

C_DEPS := $(patsubst %.c,.%.d,$(C_SRC))
CC_DEPS := $(patsubst %.cc,.%.d,$(CC_SRC))

DEPS := $(C_DEPS) $(CC_DEPS)

ifneq ($(realpath .),$(realpath $(srcdir)))
$(warning Build directory is $(realpath .))
VPATH := $(srcdir):$(VPATH)
endif

$(C_DEPS): .%.d : %.c
	$(CC) -MM $(CFLAGS) "$<"  > "$@" || (rm -f "$@"; false)
$(CC_DEPS): .%.d : %.cc
	$(CXX) -MM $(CXXFLAGS) "$<"  > "$@" || (rm -f "$@"; false)

ifneq ($(MAKECMDGOALS),clean)
-include $(DEPS)
endif

# We want to make sure that the libcrunch--liballocs interface is 
# linked in the fastest possible way.
libcrunch_preload.so: LDFLAGS += $(FINAL_LDFLAGS)
libcrunch_preload.so: LDFLAGS += -Wl,--wrap,__notify_copy
libcrunch_preload.so: LDFLAGS += -Wl,--wrap,memcpy -Wl,--wrap,memmove

# --exclude-libs hides the private malloc's symbols in our output .so,
# so that they don't override anything in the rest of the program.
comma := ,
libcrunch_preload.so: LDFLAGS += $(foreach s, \
  dlmalloc dlcalloc dlfree dlrealloc dlmemalign dlposix_memalign dlmalloc_usable_size,\
-Wl$(comma)--wrap$(comma)$(s) -Wl$(comma)--wrap$(comma)nommap_$(s))
libcrunch_preload.so libcrunch_stubs.so: LDFLAGS += -Wl,--exclude-libs=dlmalloc.a:libsystrap.a \
 -Bsymbolic # important for _etext in preload hooks

# FIXME: all this guff is because librunt is logically incomplete.
# Can we package it into some kind of librunt.lds linker script
# that pulls in the library but also sets up all this other stuff?
# + see the giant __private_strdup hack in liballocs/src/dummyweaks.c

## Direct copy paste s/allocs/crunch/g from liballocs/src/Makefile
RUNT_LDFLAGS := -Wl,--wrap,__runt_files_notify_load \
-Wl,--wrap,__runt_files_notify_unload \
-Wl,--wrap,__runt_files_metadata_by_addr \
-Wl,--wrap,__runt_segments_notify_define_segment \
-Wl,--wrap,__runt_segments_notify_destroy_segment \
-Wl,--wrap,__runt_sections_notify_define_section # there is no 'destroy section'
# if we don't do --whole-archive, then the wrapping of __runt_* doesn't work...
# ... though with a behaviour that makes no sense: librunt still calls itself rather
# than its wrapper __static_file_allocator notify_load.
libcrunch_preload.so: LDFLAGS += $(RUNT_LDFLAGS) -Wl,-O0
# NOTE that libcrunch_stubs.so is a little different: it doesn't need to wrap anything
# in librunt (because it doesn't contain a full liballocs), so just link it as a normal archive.
# BUT we need to sew up the wrappable seam in librunt.
libcrunch_stubs.so: LDFLAGS += -Wl,--defsym,__wrap___runt_files_notify_load=__runt_files_notify_load \
-Wl,--defsym,__wrap___runt_files_notify_unload=__runt_files_notify_unload \
-Wl,--defsym,__wrap___runt_files_metadata_by_addr=__runt_files_metadata_by_addr \
-Wl,--defsym,__wrap___runt_segments_notify_define_segment=__runt_segments_notify_define_segment\
-Wl,--defsym,__wrap___runt_segments_notify_destroy_segment=__runt_segments_notify_destroy_segment \
-Wl,--defsym,__wrap___runt_sections_notify_define_section=__runt_sections_notify_define_section # there is no 'destroy section'

# (This matters because we don't want multiple copies of the liballocs/librunt preload
# functions in the process! It breaks RTLD_NEXT, which we use to locate the 'real'
# dl_iterate_phdr and friends... we end up finding our own stub version.)

# FIXME: in preload case, can be clever with stubs? 
# HMM. We still have to --wrap the allocation funcs, but we could put the wrappers in the preload lib...
# BUT since they're generated per-build from the LIBCRUNCH_ALLOC_FNS content, this doesn't work --
# stick with stubs!

liballocs_cache.o: $(ALLOCS_OUT)/cache.o
	$(OBJCOPY) --redefine-sym __liballocs_uncache_all=__real___liballocs_uncache_all "$<" "$@"
liballocs_preload_renamed.a: $(ALLOCS_OUT)/liballocs_preload.a liballocs_cache.o
	cp "$<" "$@" && $(AR) d "$@" cache.o && $(AR) r "$@" liballocs_cache.o || (rm -f "$@"; false)

PRELOAD_WHOLE_ARCHIVES := liballocs_preload_renamed.a $(ALLOCS_OUT)/dlmalloc.a $(LIBRUNT_OUT)/librunt_preload.a
libcrunch_preload.so libcrunch_stubs.so: LDLIBS += -lz -Wl,--no-as-needed -ldl $(LIBUNWIND_LDLIBS) -lpthread
libcrunch_preload.so: libcrunch.o cache.o copy.o placement.o $(LIBALLOCS)/lib/liballocs_systrap.o $(LIBALLOCS)/src/private-malloc-wrapped.lds \
  $(PRELOAD_WHOLE_ARCHIVES) $(LIBDLBIND)/lib/libdlbind.a $(LIBSYSTRAP_A)
	$(CC) $(CFLAGS) -shared -o "$@" $(filter %.o %.lds,$+) $(LDFLAGS) \
-Wl,--whole-archive $(PRELOAD_WHOLE_ARCHIVES) -Wl,--no-whole-archive \
$(LIBDLBIND)/lib/libdlbind.a $(LIBSYSTRAP_A) $(LDLIBS)

libcrunch_preload.a: libcrunch.o cache.o copy.o $(LIBALLOCS)/lib/liballocs_preload.a
	$(AR) r "$@" $+

stubs.o: CFLAGS += -fPIC 

libcrunch_stubs.so: stubs.o shadow.o $(ALLOCS_OUT)/dummyweaks.o $(LIBALLOCS)/lib/liballocs_systrap.o $(LIBALLOCS)/src/private-malloc-plain.lds \
  $(ALLOCS_OUT)/dlmalloc.a $(LIBRUNT_OUT)/librunt.a $(LIBDLBIND)/lib/libdlbind.a $(LIBSYSTRAP_A)
	$(CC) $(CFLAGS) -shared -o "$@" $(filter %.o %.lds,$+) $(LDFLAGS) -Wl,--wrap,__liballocs_nudge_mmap \
-Wl,--whole-archive $(ALLOCS_OUT)/dlmalloc.a -Wl,--no-whole-archive \
$(LIBDLBIND)/lib/libdlbind.a $(LIBSYSTRAP_A) $(LIBRUNT_OUT)/librunt.a $(LDLIBS)

libcrunch_wrappers.o: softbound-libc-wrappers.c
	$(CC)  -o "$@" $(CFLAGS) -c "$<"

# have to preload the hooks yourself if you want them to hook!

clean: 
	rm -f *.o *.so *.a .*.d
