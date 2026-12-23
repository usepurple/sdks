# make            builds libpurple.a
# make test       builds and runs the tests (set PURPLE_FIXTURE to also run the live ones)
CC ?= cc
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -Wno-unused-parameter
CPPFLAGS += -Iinclude -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
UNAME := $(shell uname -s)
LIBS = -lcurl
ifeq ($(UNAME),Darwin)
  LIBS += -framework IOKit -framework CoreFoundation -framework CFNetwork -framework Security
endif
OBJ = src/purple.o src/purple_util.o vendor/monocypher/monocypher.o

libpurple.a: $(OBJ)
	ar rcs $@ $^

test/test_purple: test/test_purple.c libpurple.a
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $< libpurple.a $(LIBS)
ifeq ($(UNAME),Darwin)
	codesign --force --sign - $@
endif

test: test/test_purple
	./test/test_purple ../testdata

clean:
	rm -f $(OBJ) libpurple.a test/test_purple

.PHONY: test clean
