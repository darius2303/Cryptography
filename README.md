# Proiect Securitate si Criptografie

Student: Cristoi Darius-Stefan  
Anul III IR

## Descriere

Acest proiect este o aplicatie scrisa in C pentru criptarea si decriptarea fisierelor din linia de comanda.

Sunt implementati trei algoritmi:

- `tea` - TEA folosit in modul CTR
- `speck` - Speck64/128 folosit in modul CTR
- `rsa` - RSA cu modul de 1024 biti

Algoritmii, modul CTR si operatiile pe numere mari pentru RSA sunt implementate manual, fara librarii criptografice externe.

## Structura proiectului

```text
.
├── include/        # fisiere header
├── src/            # fisiere sursa
├── keys/           # chei pentru testare
├── input.txt       # fisier de test
├── Makefile
└── README.md
```

Fisiere importante:

- `src/main.c` - citeste argumentele din linia de comanda si alege algoritmul
- `src/tea.c` - implementarea algoritmului TEA
- `src/speck.c` - implementarea algoritmului Speck
- `src/ctr.c` - modul CTR pentru TEA si Speck
- `src/rsa.c` - criptare si decriptare RSA
- `src/bigint.c` - operatii pe numere mari de 1024 biti
- `src/utils.c` - functii ajutatoare pentru citirea cheilor si afisarea meniului

## Compilare

Pentru compilare se foloseste:

```bash
make
```

Executabilul rezultat se numeste:

```text
crypto
```

Pentru stergerea executabilului si a fisierelor generate:

```bash
make clean
```

Pentru rularea testelor:

```bash
make test
```

## Utilizare

Forma generala pentru criptare:

```bash
./crypto -a algoritm -e input -k cheie -o output
```

Forma generala pentru decriptare:

```bash
./crypto -a algoritm -d input -k cheie -o output
```

Algoritmii disponibili sunt:

```text
tea
speck
rsa
```

Optiuni:

```text
-a, --algorithm   Algoritmul folosit: tea, speck sau rsa
-e, --encrypt     Cripteaza fisierul primit ca argument
-d, --decrypt     Decripteaza fisierul primit ca argument
-k, --key         Fisierul care contine cheia
-o, --output      Fisierul rezultat
-h, --help        Afiseaza meniul de ajutor
```

## Exemple

### TEA + CTR

Criptare:

```bash
./crypto -a tea -e input.txt -k keys/tea.key -o tea_encrypted.enc
```

Decriptare:

```bash
./crypto -a tea -d tea_encrypted.enc -k keys/tea.key -o tea_decrypted.txt
```

Verificare:

```bash
diff input.txt tea_decrypted.txt
```

### Speck + CTR

Criptare:

```bash
./crypto -a speck -e input.txt -k keys/speck.key -o speck_encrypted.enc
```

Decriptare:

```bash
./crypto -a speck -d speck_encrypted.enc -k keys/speck.key -o speck_decrypted.txt
```

Verificare:

```bash
diff input.txt speck_decrypted.txt
```

### RSA

Pentru RSA se foloseste cheia publica la criptare si cheia privata la decriptare.

Criptare:

```bash
./crypto -a rsa -e rsa_input.txt -k keys/rsa_public.key -o rsa_encrypted.enc
```

Decriptare:

```bash
./crypto -a rsa -d rsa_encrypted.enc -k keys/rsa_private.key -o rsa_decrypted.txt
```

Verificare:

```bash
diff rsa_input.txt rsa_decrypted.txt
```

## Formatul cheilor

Cheile pentru TEA si Speck sunt chei simetrice de 16 bytes, scrise in hexazecimal. Asta inseamna 32 de caractere hex.

Exemplu:

```text
00112233445566778899AABBCCDDEEFF
```

Cheia publica RSA are formatul:

```text
n=...
e=...
```

Cheia privata RSA are formatul:

```text
n=...
d=...
```

Unde:

- `n` este modulul RSA
- `e` este exponentul public
- `d` este exponentul privat

## Detalii despre implementare

TEA si Speck sunt algoritmi simetrici pe blocuri de 64 biti. In acest proiect sunt folositi in modul CTR. Modul CTR genereaza un flux de cheie prin criptarea unui contor pornind de la un IV, iar apoi combina acest flux cu datele prin XOR.

Deoarece XOR este reversibil, aceeasi logica de CTR se foloseste atat pentru criptare, cat si pentru decriptare.

RSA este implementat folosind o structura proprie pentru numere mari:

```c
typedef struct {
    uint32_t words[32];
} BigInt1024;
```

Aceasta structura permite lucrul cu numere de 1024 biti, necesare pentru valorile `n`, `e`, `d`, mesajul criptat si mesajul decriptat.

In implementarea RSA din proiect, fiecare byte din fisier este criptat separat si salvat intr-un bloc de 128 bytes.

## Limitari

Implementarea RSA nu foloseste padding criptografic, precum OAEP, iar criptarea fiecarui byte separat nu este eficienta pentru fisiere mari.

Pentru aplicatii reale ar trebui folosite librarii criptografice cunoscute.
