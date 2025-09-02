CC = gcc
CFLAGS = -Wall -Wextra

all:
	$(CC) $(CFLAGS) main.c -o psniff

