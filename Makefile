CC ?= gcc
CFLAGS ?= -std=gnu11 -O2 -g -Wall -Wextra -Wconversion

all: fake_syscalls minimal_strace

fake_syscalls: fake_syscalls.c
	$(CC) $(CFLAGS) -o $@ $<

minimal_strace: minimal_strace.c
	$(CC) $(CFLAGS) -o $@ $<

test:
	python3 -m unittest discover -s tests -v

clean:
	rm -f fake_syscalls minimal_strace *.o

.PHONY: all test clean
