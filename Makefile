CC     = gcc
CFLAGS = -Wall -Wextra -O2 -g -pthread

lbproxy: lbproxy.c
	$(CC) $(CFLAGS) -o $@ $<

check: lbproxy
	./tests/test.sh

clean:
	rm -rf lbproxy *.o *.dSYM

.PHONY: check clean
