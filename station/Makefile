CC ?= gcc
CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -Wpedantic -Imain
SANFLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer
CORE_SRCS := main/protocol.c main/flash_log.c main/rssi_filter.c main/sha256.c

.PHONY: all test shared clean

all: test

test_station: $(CORE_SRCS) tests/test_station.c
	$(CC) $(CFLAGS) $(SANFLAGS) $(CORE_SRCS) tests/test_station.c -o test_station

libstation.so: $(CORE_SRCS)
	$(CC) $(CFLAGS) -fPIC -shared $(CORE_SRCS) -o libstation.so

test: test_station
	./test_station

shared: libstation.so

clean:
	rm -f test_station libstation.so
