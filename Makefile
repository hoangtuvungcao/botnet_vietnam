# VIET-NAM Sovereign Master Suite Makefile

CC=gcc
CFLAGS=-O3 -pthread -std=c99 -D_GNU_SOURCE
GO=go

ALL: bot_binary cnc_binary api_binary

bot_binary:
	$(CC) $(CFLAGS) bot/*.c -o bot_binary -Ibot/

cnc_binary:
	$(CC) $(CFLAGS) cnc/src/cnc.c -o cnc_binary

api_binary:
	$(GO) build -o api_binary api/main.go

clean:
	rm -f bot_binary cnc_binary api_binary
