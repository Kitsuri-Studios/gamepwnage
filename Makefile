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

BUILD_DIR    := build
LIB_NAME     := gamepwnage

INC_DIR      := include/gamepwnage
CFLAGS       := -std=gnu11 -fPIC -I$(INC_DIR) -DGPWN_USING_BUILD_CONFIG
LDFLAGS      :=
LDLIBS       :=

SRCS := \
	src/bknd/dynlib.c \
	src/bknd/extras.c \
	src/bknd/inlinehook.c \
	src/bknd/logger.c \
	src/bknd/mem.c \
	src/bknd/memscan.c \
	src/bknd/multihook.c \
	src/bknd/nop.c \
	src/bknd/plthook.c \
	src/bknd/proc.c \
	src/bknd/vftable.c

HEADERS := \
	$(INC_DIR)/config.h \
	$(INC_DIR)/dynlib.h \
	$(INC_DIR)/extras.h \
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
	$(INC_DIR)/vftable.h

ifeq ($(ARCH),aarch64)
SRCS += \
	src/arch/aarch64/armhook.c \
	src/arch/aarch64/reloc_aarch64.c \
	src/arch/aarch64/pac.c
HEADERS += $(INC_DIR)/armhook.h
CFLAGS_pac.c := -march=armv8.3-a
else ifneq (,$(filter arm% armv7%,$(ARCH)))
SRCS += \
	src/arch/arm/armhook.c \
	src/arch/arm/reloc_arm.c
HEADERS += $(INC_DIR)/armhook.h
else ifneq (,$(filter x86_64 i386 i686 amd64,$(ARCH)))
SRCS += src/arch/x86/hook86.c
HEADERS += $(INC_DIR)/hook86.h
endif

OBJS := $(SRCS:%.c=$(BUILD_DIR)/%.o)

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

.PHONY: all static shared clean install test test-host test-matrix

all: $(LIB_FILE)


test-host:
	chmod +x Tester/runners/run_host.sh
	./Tester/runners/run_host.sh


test-matrix:
	command -v python3 >/dev/null || { echo "need python3 for matrix summary"; exit 1; }
	chmod +x Tester/runners/run_matrix.sh
	./Tester/runners/run_matrix.sh

test: test-matrix

static:
	@$(MAKE) BUILD_SHARED=0 CC="$(CC)" AR="$(AR)" DEBUG="$(DEBUG)" LOGGING="$(LOGGING)" SIMD="$(SIMD)" ARCH="$(ARCH)" all

shared:
	@$(MAKE) BUILD_SHARED=1 CC="$(CC)" AR="$(AR)" DEBUG="$(DEBUG)" LOGGING="$(LOGGING)" SIMD="$(SIMD)" ARCH="$(ARCH)" all

$(BUILD_DIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(CFLAGS_$(notdir $<)) -c $< -o $@

$(BUILD_DIR)/lib$(LIB_NAME).a: $(OBJS)
	$(AR) rcs $@ $^
	$(RANLIB) $@

$(BUILD_DIR)/lib$(LIB_NAME).so: $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

clean:
	rm -rf $(BUILD_DIR)

install: all
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/include/gamepwnage
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/lib
	$(INSTALL) -d $(DESTDIR)$(PREFIX)/share/licenses/gamepwnage
	$(INSTALL) -m 644 $(HEADERS) $(DESTDIR)$(PREFIX)/include/gamepwnage/
	$(INSTALL) -m 644 $(LIB_FILE) $(DESTDIR)$(PREFIX)/lib/
	$(INSTALL) -m 644 LICENSE $(DESTDIR)$(PREFIX)/share/licenses/gamepwnage/
