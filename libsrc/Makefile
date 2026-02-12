
CC       := gcc
AR       := ar
CFLAGS   := -Wall -O2 -I../include
ARFLAGS  := rcs

TARGET   := libaescrypt.a
SRC      := aescrypt_lib.c
OBJ      := $(SRC:.c=.o)
HDR      := ../include/aescrypt_lib.h

LIBDIR   := ../lib

all: $(TARGET) install

$(TARGET): $(OBJ)
	$(AR) $(ARFLAGS) $@ $^

%.o: %.c $(HDR)
	$(CC) $(CFLAGS) -c $< -o $@

install: $(TARGET)
	@echo ""
	@echo ">>> [lib] Installing to $(LIBDIR)/"
	@mkdir -p $(LIBDIR)
	cp -fp $(TARGET) $(LIBDIR)/

clean:
	rm -f *.o $(TARGET)

.PHONY: all install clean

