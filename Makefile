-include config.mk

CC       ?= gcc
AR       ?= ar
RANLIB   ?= ranlib
INSTALL  ?= install

PREFIX   ?= /usr/local
DESTDIR  ?=

ARCH     ?= $(shell uname -m 2>/dev/null || echo unknown)
OS       ?= $(shell uname -s 2>/dev/null || echo unknown)

BUILD_SHARED ?= 0
DEBUG        ?= 0
LOGGING      ?= 0
SIMD         ?= 0

BUILD_DIR    ?= build
LIB_NAME     := gamepwnage

INC_DIR      := include/gamepwnage
CFLAGS       := -std=gnu11 -fPIC -pthread -I$(INC_DIR) -DGPWN_USING_BUILD_CONFIG
LDFLAGS      :=
LDLIBS       := -lpthread

SRCS := \
	src/bknd/backtrace.c \
	src/bknd/crash.c \
	src/bknd/derive.c \
	src/bknd/dynlib.c \
	src/bknd/extras.c \
	src/bknd/fnwalk.c \
	src/bknd/inlinehook.c \
	src/bknd/logger.c \
	src/bknd/mem.c \
	src/bknd/memscan.c \
	src/bknd/multihook.c \
	src/bknd/nop.c \
	src/bknd/plthook.c \
	src/bknd/proc.c \
	src/bknd/signal_hook.c \
	src/bknd/steal_check.c \
	src/bknd/vftable.c \
	src/bknd/xref.c \
	src/arch/decode_host.c \
	src/arch/aarch64/decode_aarch64.c \
	src/arch/aarch64/prologue_aarch64.c \
	src/arch/arm/decode_arm.c \
	src/arch/arm/prologue_arm.c \
	src/arch/x86/decode_x86.c \
	src/arch/x86/prologue_x86.c

HEADERS := \
	$(INC_DIR)/config.h \
	$(INC_DIR)/derive.h \
	$(INC_DIR)/dynlib.h \
	$(INC_DIR)/extras.h \
	$(INC_DIR)/fnwalk.h \
	$(INC_DIR)/gpwn_signal.h \
	$(INC_DIR)/inlinehook.h \
	$(INC_DIR)/logger.h \
	$(INC_DIR)/mem.h \
	$(INC_DIR)/memscan.h \
	$(INC_DIR)/multihook.h \
	$(INC_DIR)/nop.h \
	$(INC_DIR)/platform.h \
	$(INC_DIR)/plthook.h \
	$(INC_DIR)/proc.h \
	$(INC_DIR)/reloc.h \
	$(INC_DIR)/vftable.h \
	$(INC_DIR)/xref.h \
	$(INC_DIR)/arch/decode.h \
	$(INC_DIR)/arch/aarch64_decode.h \
	$(INC_DIR)/arch/aarch64_prologue.h \
	$(INC_DIR)/arch/arm_decode.h \
	$(INC_DIR)/arch/arm_prologue.h \
	$(INC_DIR)/arch/x86_decode.h \
	$(INC_DIR)/arch/x86_prologue.h

ifeq ($(ARCH),aarch64)
SRCS += \
	src/arch/aarch64/armhook.c \
	src/arch/aarch64/reloc_aarch64.c \
	src/arch/aarch64/pac.c \
	src/arch/aarch64/pac_xpaci.S
HEADERS += $(INC_DIR)/armhook.h
else ifneq (,$(filter arm% armv7%,$(ARCH)))
SRCS += \
	src/arch/arm/armhook.c \
	src/arch/arm/reloc_arm.c
HEADERS += $(INC_DIR)/armhook.h
else ifneq (,$(filter x86_64 i386 i686 amd64,$(ARCH)))
SRCS += \
	src/arch/x86/hook86.c \
	src/arch/x86/reloc_x86.c
HEADERS += $(INC_DIR)/hook86.h
endif

OBJS := $(patsubst %.c,$(BUILD_DIR)/%.o,$(patsubst %.S,$(BUILD_DIR)/%.o,$(SRCS)))

ifeq ($(DEBUG),1)
CFLAGS += -DGPWN_DEBUG -DGPWN_LOGGING -g -O0
else
CFLAGS += -O2
endif

ifeq ($(LOGGING),1)
CFLAGS += -DGPWN_LOGGING
endif

ifeq ($(SIMD),1)
ifneq (,$(filter arm% armv7%,$(ARCH)))
ifneq ($(ARCH),aarch64)
CFLAGS += -DUSING_NEON -mfpu=neon -mfloat-abi=hard
endif
endif
ifeq ($(ARCH),aarch64)
CFLAGS += -DUSING_NEON
endif
ifneq (,$(filter x86_64 i386 i686 amd64,$(ARCH)))
CFLAGS += -DUSING_AVX2 -mavx2
endif
endif

ifneq (,$(findstring android,$(CC)))
else ifeq ($(OS),Linux)
CFLAGS += -D_GNU_SOURCE
LDLIBS += -ldl
endif

ifeq ($(BUILD_SHARED),1)
LIB_FILE := $(BUILD_DIR)/lib$(LIB_NAME).so
CFLAGS += -DEXPORT_SYM
LDFLAGS += -shared -Wl,-soname,lib$(LIB_NAME).so
else
LIB_FILE := $(BUILD_DIR)/lib$(LIB_NAME).a
endif

.PHONY: all static shared clean install test test-host test-matrix stress

all: $(LIB_FILE)


test-host:
	chmod +x Tester/runners/run_host.sh
	./Tester/runners/run_host.sh


test-matrix:
	command -v python3 >/dev/null || { echo "need python3 for matrix summary"; exit 1; }
	chmod +x Tester/runners/run_matrix.sh
	./Tester/runners/run_matrix.sh

test: test-matrix

stress:
	chmod +x tests/stress/run_stress.sh
	./tests/stress/run_stress.sh --quick

static:
	@$(MAKE) BUILD_SHARED=0 CC="$(CC)" AR="$(AR)" DEBUG="$(DEBUG)" LOGGING="$(LOGGING)" SIMD="$(SIMD)" ARCH="$(ARCH)" all

shared:
	@$(MAKE) BUILD_SHARED=1 CC="$(CC)" AR="$(AR)" DEBUG="$(DEBUG)" LOGGING="$(LOGGING)" SIMD="$(SIMD)" ARCH="$(ARCH)" all

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CFLAGS_$(notdir $<)) -c $< -o $@

$(BUILD_DIR)/%.o: %.S
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/lib$(LIB_NAME).a: $(OBJS)
	$(AR) rcs $@ $^
	$(RANLIB) $@

$(BUILD_DIR)/lib$(LIB_NAME).so: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

clean:
	rm -rf $(BUILD_DIR)

install: all
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/include/gamepwnage
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/include/gamepwnage/arch
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/lib
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/share/licenses/gamepwnage
	$(INSTALL) -m 644 $(HEADERS) $(DESTDIR)$(PREFIX)/include/gamepwnage/
	$(INSTALL) -m 644 $(LIB_FILE) $(DESTDIR)$(PREFIX)/lib/
	$(INSTALL) -m 644 LICENSE $(DESTDIR)$(PREFIX)/share/licenses/gamepwnage/
