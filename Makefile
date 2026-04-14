CC = gcc
CFLAGS = -Wall -O2 -g

all: udpsip

udpsip: udpsip.c sip.c sip.h
	$(CC) $(CFLAGS) -o $@ udpsip.c sip.c

clean:
	rm -f udpsip

.PHONY: all clean
