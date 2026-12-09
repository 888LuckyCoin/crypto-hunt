CC ?= cc
CFLAGS ?= -O3 -march=native -fopenmp
LDLIBS ?= -lcrypto -lsecp256k1

mtbip: src/mtbip.c src/bip39_words.h
	$(CC) $(CFLAGS) -o $@ src/mtbip.c $(LDLIBS)

clean:
	rm -f mtbip
.PHONY: clean
