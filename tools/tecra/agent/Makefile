# TAGENT.EXE: agent stanowiska testowego na Tecrze (Windows 98, PE 32-bit, bez CRT).
# Opis: docs/03-stanowisko.md.
#
#   make          buduje build/tagent.exe i sprawdza go (pe9x.py check-exe)
#   make clean

CROSS   ?= i686-w64-mingw32-
CC      := $(CROSS)gcc
OBJDUMP := $(CROSS)objdump
PYTHON  ?= python3 -I
ROOT    := ../../..

CFLAGS  := -std=gnu99 -O2 -Wall -Wextra -march=pentium2 -mtune=pentium3 \
           -ffreestanding -fno-tree-loop-distribute-patterns -fno-stack-protector \
           -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-ident -fno-common
LDFLAGS := -nostdlib -s \
           -Wl,--entry,_WinMainCRTStartup \
           -Wl,--subsystem,windows:4.0 \
           -Wl,--major-os-version,4,--minor-os-version,0 \
           -Wl,--major-image-version,0,--minor-image-version,0 \
           -Wl,--file-alignment,0x200,--section-alignment,0x1000 \
           -Wl,--disable-dynamicbase,--disable-nxcompat
LIBS    := -lwsock32 -ladvapi32 -luser32 -lkernel32 -lgcc

OBJS    := build/agent.o build/crt.o
EXE     := build/tagent.exe

all: $(EXE) check

build/agent.o: agent.c ../tridev.h | build
	$(CC) $(CFLAGS) -c -o $@ $<

build/crt.o: $(ROOT)/lib/crt.c | build
	$(CC) $(CFLAGS) -c -o $@ $<

$(EXE): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) $(LIBS)
	$(PYTHON) $(ROOT)/tools/pe9x.py fixup-exe $@

check: $(EXE)
	$(PYTHON) $(ROOT)/tools/pe9x.py check-exe $(EXE)
	@if $(OBJDUMP) -d $(EXE) | grep -q -E '%xmm|%ymm'; then \
	    echo "BŁĄD: kod używa rejestrów SSE/AVX"; exit 1; fi

build:
	mkdir -p build

clean:
	rm -rf build

.PHONY: all check clean
