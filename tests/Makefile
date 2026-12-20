check: build/wpa2_test
	./build/wpa2_test
build/wpa2_test: wpa2_test.c ../lib/wpa2.c ../lib/wpa2.h
	mkdir -p build
	cc -std=gnu99 -O2 -Wall -Wextra -fsanitize=address,undefined -o $@ wpa2_test.c ../lib/wpa2.c
.PHONY: check
