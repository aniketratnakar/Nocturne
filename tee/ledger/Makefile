# Host build of the portable ledger core (unit tests + Python cross-check driver).
CC      ?= cc
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Werror -pedantic -fsanitize=address,undefined
OUT     ?= build

all: $(OUT)/test_ledger $(OUT)/ledger_cli

$(OUT):
	mkdir -p $(OUT)

$(OUT)/test_ledger: ledger.c test_ledger.c ledger.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ ledger.c test_ledger.c

$(OUT)/ledger_cli: ledger.c ledger_cli.c ledger.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ ledger.c ledger_cli.c

test: $(OUT)/test_ledger
	./$(OUT)/test_ledger

clean:
	rm -rf $(OUT)

.PHONY: all test clean
