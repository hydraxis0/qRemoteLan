# Build qremotelan.elf with the open-source PS5 payload SDK
# (https://github.com/ps5-payload-dev/sdk).
# Does NOT upload or run anything on the PS5.
PS5_PAYLOAD_SDK ?= $(HOME)/.ps5-payload-sdk/sdk/v0.41.1/opt/ps5-payload-sdk
LLVM_CONFIG ?= $(shell command -v llvm-config 2>/dev/null || echo /opt/homebrew/opt/llvm@23/bin/llvm-config)
export LLVM_CONFIG

include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk

STRIP := $(PS5_PAYLOAD_SDK)/bin/prospero-strip
CFLAGS := -Wall -Wextra -O2 -fno-omit-frame-pointer -fno-stack-protector -ffile-prefix-map=$(CURDIR)=.
ELF := dist/qremotelan.elf

all: $(ELF)

$(ELF): main.c ui_html.h
	mkdir -p dist
	$(CC) $(CFLAGS) -o $@ main.c -Wl,--no-as-needed -lSceNet -lSceSystemService -lSceUserService
	$(STRIP) --strip-all $@

clean:
	rm -rf dist

.PHONY: all clean
