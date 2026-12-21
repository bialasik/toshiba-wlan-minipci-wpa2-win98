# Programy pomocnicze dla stanowiska na Tecrze (Windows 98, PE 32-bit, bez CRT).
# Opis: docs/03-stanowisko.md.
#
#   make          buduje build/*.exe i sprawdza je (pe9x.py check-exe)
#   make clean

CROSS   ?= i686-w64-mingw32-
CC      := $(CROSS)gcc
OBJDUMP := $(CROSS)objdump
PYTHON  ?= python3 -I
ROOT    := ../../..

CFLAGS  := -std=gnu99 -O2 -Wall -Wextra -march=pentium2 -mtune=pentium3 \
           -ffreestanding -fno-tree-loop-distribute-patterns -fno-stack-protector \
           -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-ident -fno-common \
           -I..
LDFLAGS := -nostdlib -s \
           -Wl,--entry,_WinMainCRTStartup \
           -Wl,--subsystem,windows:4.0 \
           -Wl,--major-os-version,4,--minor-os-version,0 \
           -Wl,--major-image-version,0,--minor-image-version,0 \
           -Wl,--file-alignment,0x200,--section-alignment,0x1000 \
           -Wl,--disable-dynamicbase,--disable-nxcompat
LIBS    := -luser32 -lkernel32 -lgcc

EXES    := build/pcihdr.exe build/pciw.exe build/pslist.exe build/fpart.exe build/hermt.exe \
           build/cardrst.exe build/fwram.exe build/hwpref.exe build/wifilink.exe build/httpget.exe

all: $(EXES) check

build/%.o: %.c bench.h hermes.h ../tridev.h | build
	$(CC) $(CFLAGS) -c -o $@ $<

build/crt.o: $(ROOT)/lib/crt.c | build
	$(CC) $(CFLAGS) -c -o $@ $<

build/wpa2.o: $(ROOT)/lib/wpa2.c $(ROOT)/lib/wpa2.h | build
	$(CC) $(CFLAGS) -c -o $@ $<

build/hermt.o: $(ROOT)/lib/wpa2.h
build/hermt.exe: build/wpa2.o
build/wifilink.exe: LIBS += -lshell32 -lole32 -luuid
build/httpget.exe: LIBS += -lwsock32

build/%.exe: build/%.o build/bench.o build/crt.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)
	$(PYTHON) $(ROOT)/tools/pe9x.py fixup-exe $@

check: $(EXES)
	@for e in $(EXES); do $(PYTHON) $(ROOT)/tools/pe9x.py check-exe $$e || exit 1; done
	@if $(OBJDUMP) -d $(EXES) | grep -q -E '%xmm|%ymm'; then \
	    echo "BŁĄD: kod używa rejestrów SSE/AVX"; exit 1; fi

build:
	mkdir -p build

clean:
	rm -rf build

.PHONY: all check clean
.SECONDARY:
