CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
LDLIBS = -lm

all: build/ctsig

build/ctsig: src/main.c src/ctsig.h src/sha256.h
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ src/main.c $(LDLIBS)

# the same program with the portable C compression function (no SHA-2 CPU instructions)
build/ctsig_portable: src/main.c src/ctsig.h src/sha256.h
	@mkdir -p build
	$(CC) $(CFLAGS) -DCT_PORTABLE -o $@ src/main.c $(LDLIBS)

test: build/ctsig build/ctsig_portable
	./build/ctsig selftest
	./build/ctsig_portable selftest
	sh test/kat.sh build/ctsig
	sh test/kat.sh build/ctsig_portable
	sh test/openssl.sh build/ctsig

clean:
	rm -rf build

.PHONY: all test clean
