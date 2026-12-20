CROSS   ?= i686-w64-mingw32-
CC      := $(CROSS)gcc
OBJDUMP := $(CROSS)objdump
PYTHON  ?= python3 -I
ROOT    := ..

CFLAGS  := -std=gnu99 -O2 -Wall -Wextra -march=pentium2 -mtune=pentium3 \
           -ffreestanding -fno-tree-loop-distribute-patterns -fno-stack-protector \
           -fno-asynchronous-unwind-tables -fno-unwind-tables -fno-ident -fno-common \
           -I. -I../tools/tecra/bench -I../tools/tecra -fno-strict-aliasing
LDFLAGS := -nostdlib -s \
           -Wl,--entry,_WinMainCRTStartup \
           -Wl,--subsystem,windows:4.0 \
           -Wl,--major-os-version,4,--minor-os-version,0 \
           -Wl,--major-image-version,0,--minor-image-version,0 \
           -Wl,--file-alignment,0x200,--section-alignment,0x1000 \
           -Wl,--disable-dynamicbase,--disable-nxcompat
LIBS    := -luser32 -lkernel32 -lgcc

COMMON = ../lib/crt.c ../lib/wpa2.c
HEADERS = hw.h hwpaapi.h ndis98.h ../lib/wpa2.h
all: build/hwpa.sys build/hwctl.exe build/wifi.exe build/hwpa.inf
	@for e in build/*.exe; do $(PYTHON) ../tools/pe9x.py check-exe $$e || exit 1; done
	@if $(OBJDUMP) -d build/*.exe build/hwpa.sys | grep -Eq '%xmm|%ymm'; then exit 1; fi

build:
	mkdir -p build

build/hwprobe.sys: CFLAGS += -DHWPA_PROBE
build/hwpa.sys build/hwprobe.sys: mp.c wlan.c card.c $(COMMON) $(HEADERS) native.py ../tools/tecra/bench/hermes.h | build
	$(CC) $(CFLAGS) -nostdlib -s -Wl,--entry,_DriverEntry@8,--subsystem,native:5.0 \
	    -Wl,--image-base,0x10000,--file-alignment,0x200,--section-alignment,0x200 \
	    -Wl,--disable-dynamicbase,--disable-nxcompat,--enable-reloc-section \
	    -o $@ $(filter %.c,$^) -lndis -lhal -lntoskrnl -lgcc
	$(PYTHON) native.py $@

build/hwtest.exe: ../tools/tecra/bench/hwtest.c ../tools/tecra/bench/bench.c ../lib/crt.c | build
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -ladvapi32 $(LIBS)
	$(PYTHON) ../tools/pe9x.py fixup-exe $@
	$(PYTHON) ../tools/pe9x.py check-exe $@

build/hwctl.exe: ../tools/tecra/bench/bench.c
build/%.exe: ../app/%.c ../app/client.c ../app/client.h $(COMMON) $(HEADERS) | build
	$(CC) $(CFLAGS) -fexec-charset=CP1250 $(LDFLAGS) -o $@ $(filter %.c,$^) -ladvapi32 -lgdi32 $(LIBS)
	$(PYTHON) ../tools/pe9x.py fixup-exe $@

build/hwpa.inf: hwpa.inf | build
	awk '{printf "%s\r\n",$$0}' $< > $@
.PHONY: all

package: all
	$(MAKE) -C ../tools/tecra/bench build/fwram.exe build/wifilink.exe
	$(PYTHON) ../tools/pe9x.py check-exe ../tools/tecra/bench/build/fwram.exe
	$(PYTHON) ../tools/pe9x.py check-exe ../tools/tecra/bench/build/wifilink.exe
	$(PYTHON) package.py

.PHONY: package
