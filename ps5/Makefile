# Build qremotelan.elf with the open-source PS5 payload SDK
# (https://github.com/ps5-payload-dev/sdk, v0.50+ / main for 14.10-14.42 support).
# Does NOT upload or run anything on the PS5.
PS5_PAYLOAD_SDK ?= $(firstword $(wildcard $(HOME)/.ps5-payload-sdk/sdk/v0.50-main/ps5-payload-sdk /opt/ps5-payload-sdk $(HOME)/.ps5-payload-sdk/sdk/v0.41.1/opt/ps5-payload-sdk))
LLVM_CONFIG ?= $(shell command -v llvm-config 2>/dev/null || echo /opt/homebrew/opt/llvm@23/bin/llvm-config)
export LLVM_CONFIG

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

STRIP := $(PS5_PAYLOAD_SDK)/bin/prospero-strip
CFLAGS := -Wall -Wextra -O2 -fno-omit-frame-pointer -fno-stack-protector -ffile-prefix-map=$(CURDIR)=.
LDFLAGS := -Wl,-m,elf_x86_64 -Wl,-z,lazy
ELF := dist/qremotelan.elf

all: $(ELF)

$(ELF): main.c ui_html.h
	mkdir -p dist
	$(CC) $(CFLAGS) -o $@ main.c -Wl,--no-as-needed -lSceNet -lSceSystemService -lSceUserService $(LDFLAGS)
	$(STRIP) --strip-all $@

clean:
	rm -rf dist

.PHONY: all clean
