CC=gcc
CFLAGS=-O2 -Wall -Wextra -pedantic -std=c11
LDFLAGS=
LIBS=-lpthread

all: bakery

bakery: bakery.o
	$(CC) $(CFLAGS) -o $@ $^ $(LIBS) $(LDFLAGS)

bakery.o: bakery.c

clean:
	rm -f bakery bakery.o

.PHONY: all clean
