CC     ?= cc
CFLAGS ?= -O3 -Wall -Wextra -std=c11
BINS   := test bsum verify5 extend1 gauss2 wagner3 rho4 rho5
DEMO   := .demo
BITS   ?= 48

all: $(BINS)

test: test.c brittle.h
	$(CC) $(CFLAGS) $< -o $@
bsum verify5: %: %.c brittle.h
	$(CC) $(CFLAGS) $< -o $@
extend1: attacks/extend1.c brittle.h
	$(CC) $(CFLAGS) $< -o $@
gauss2 wagner3: %: attacks/%.c attacks/io.h brittle.h
	$(CC) $(CFLAGS) $< -o $@
rho4 rho5: %: attacks/%.c attacks/rho.h attacks/aes_neon.h brittle.h
	$(CC) $(CFLAGS) -pthread $< -o $@ -lm

# known answers and CLI/I-O tests, then every attack end to end (each self-verifies)
check: $(BINS)
	./test
	sh ./test-cli.sh
	./extend1
	rm -rf $(DEMO) && mkdir $(DEMO)
	printf 'I owe you $$10.\n' > $(DEMO)/a.txt && printf 'I owe you $$10,000.\n' > $(DEMO)/b.txt
	./gauss2 $(DEMO)/a.txt $(DEMO)/b.txt
	printf 'I owe you $$10.\n' > $(DEMO)/a.txt && printf 'I owe you $$10,000.\n' > $(DEMO)/b.txt
	./wagner3 $(DEMO)/a.txt $(DEMO)/b.txt
	./rho4 $(BITS)
	./rho5 $(BITS)
	rm -rf $(DEMO)
	$(MAKE) -s verify-challenges

# every committed challenge solution must still verify
verify-challenges: verify5
	@for d in challenges/t*; do \
	  out=$$(./verify5 $$d/a.txt $$d/b.txt 2>&1) || { echo "$$out"; exit 1; }; echo "$$d: $${out##*; }"; done
	@for d in challenges/r*; do \
	  out=$$(./verify5 -r $${d#challenges/r} $$d/a.txt $$d/b.txt 2>&1) || { echo "$$out"; exit 1; }; echo "$$d: $${out##*; }"; done

# the same on x86_64 Linux (portable AES everywhere) and arm64 Linux, in Docker
check-x86:
	docker run --rm --platform linux/amd64 -v "$$PWD":/src -w /src gcc:14 \
	  sh -c 'make clean && make check BITS=40 && make clean'
check-linux:
	docker run --rm --platform linux/arm64 -v "$$PWD":/src -w /src gcc:14 \
	  sh -c 'make clean && make check CFLAGS="-O3 -Wall -Wextra -std=c11 -march=armv8-a+crypto" && make clean'

clean:
	rm -rf $(BINS) $(DEMO)

.PHONY: all check verify-challenges check-x86 check-linux clean
