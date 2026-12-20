check: build/wpa2_test build/wlan_test
	./build/wpa2_test
	./build/wlan_test
build/wpa2_test: wpa2_test.c ../lib/wpa2.c ../lib/wpa2.h
	mkdir -p build
	cc -std=gnu99 -O2 -Wall -Wextra -fsanitize=address,undefined -o $@ wpa2_test.c ../lib/wpa2.c
.PHONY: check
build/wlan_test: wlan_test.c ../drv/wlan.c ../drv/hw.h ../drv/hwpaapi.h ../lib/wpa2.c ../lib/wpa2.h
	mkdir -p build
	cc -std=gnu99 -O2 -Wall -Wextra -fsanitize=address,undefined -o $@ wlan_test.c ../drv/wlan.c ../lib/wpa2.c
