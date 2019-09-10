IDIR=.
CC=gcc
CFLAGS=-I$(IDIR)

ODIR=.
LDIR=.

LIBS=#-lm

_DEPS = fake_syscalls.h minimal_strace.h
DEPS = $(patsubst %,$(IDIR)/%,$(_DEPS))

_OBJ = fake_syscalls.o
OBJ = $(patsubst %,$(ODIR)/%,$(_OBJ))

_OBJ_STRACE = minimal_strace.o
OBJ_STRACE = $(patsubst %,$(ODIR)/%,$(_OBJ_STRACE))

$(ODIR)/%.o: %.c $(DEPS)
	$(CC) -c -o $@ $< $(CFLAGS)

fake_syscalls: $(OBJ)
	$(CC) -o $@ $^ $(CFLAGS) $(LIBS)

minimal_strace: $(OBJ_STRACE)
	$(CC) -o $@ $^ $(CFLAGS) $(LIBS)

.PHONY: clean

clean:
	rm -f $(ODIR)/*.o *~ core $(INCDIR)/*~
