# Normal-world client. Cross-compile against optee_client:
#   make -C tee/host CROSS_COMPILE=aarch64-linux-gnu- TEEC_EXPORT=$(OPTEE_CLIENT)/out/export/usr
CC      = $(CROSS_COMPILE)gcc
TEEC_EXPORT ?= /usr
CFLAGS  += -O2 -std=c11 -Wall -Wextra -I$(TEEC_EXPORT)/include
LDFLAGS += -L$(TEEC_EXPORT)/lib -lteec

lunashard-ledger: lunashard_ledger_client.c ../ledger/ledger.c
	$(CC) $(CFLAGS) -D_DEFAULT_SOURCE -o $@ $^ $(LDFLAGS)

clean:
	rm -f lunashard-ledger

.PHONY: clean
