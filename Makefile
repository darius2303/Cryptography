CC = gcc
CFLAGS = -Wall -Wextra -std=c17 -Iinclude

SRC = src/main.c src/tea.c src/speck.c src/ctr.c src/utils.c src/bigint.c src/rsa.c
OUT = crypto

all:
	$(CC) $(CFLAGS) $(SRC) -o $(OUT)

clean:
	rm -f $(OUT)
	rm -f tea_encrypted.enc tea_decrypted.txt
	rm -f speck_encrypted.enc speck_decrypted.txt
	rm -f rsa_encrypted.enc rsa_decrypted.txt
	rm -f rsa_input.txt

test: all
	./crypto -a tea -e input.txt -k keys/tea.key -o tea_encrypted.enc
	./crypto -a tea -d tea_encrypted.enc -k keys/tea.key -o tea_decrypted.txt
	diff input.txt tea_decrypted.txt
	./crypto -a speck -e input.txt -k keys/speck.key -o speck_encrypted.enc
	./crypto -a speck -d speck_encrypted.enc -k keys/speck.key -o speck_decrypted.txt
	diff input.txt speck_decrypted.txt
	echo "test rsa" > rsa_input.txt
	./crypto -a rsa -e rsa_input.txt -k keys/rsa_public.key -o rsa_encrypted.enc
	./crypto -a rsa -d rsa_encrypted.enc -k keys/rsa_private.key -o rsa_decrypted.txt
	diff rsa_input.txt rsa_decrypted.txt