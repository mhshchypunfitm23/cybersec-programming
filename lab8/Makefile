CC = gcc
CFLAGS = -g -O0 -Wall

all: vuln_app

vuln_app: src/vuln_app.c
	$(CC) $(CFLAGS) src/vuln_app.c -o vuln_app

clean:
	rm -f vuln_app fixed_app
