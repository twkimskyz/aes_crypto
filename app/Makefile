
CC        := gcc
CFLAGS    := -Wall -O2 -I../include
LDFLAGS   := -L../lib -laescrypt -lcrypto -ldl
INCLUDES  := -I../libsrc

TARGETS   := enc dec benchmark
SRCS      := enc.c dec.c benchmark.c
OBJS      := $(SRCS:.c=.o)

LIBAESCRYPT := ../lib/libaescrypt.a

all: $(TARGETS)

$(TARGETS): %: %.o $(LIBAESCRYPT)
	$(CC) $(CFLAGS) $(INCLUDES) -o $@ $< $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDES) -c -o $@ $<

clean:
	rm -f $(TARGETS) $(OBJS)

.PHONY: all clean
