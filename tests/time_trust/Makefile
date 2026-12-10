# Standalone build for the time_trust component and its verification tools.

ROOT := ../..

CC ?= cc
AR ?= ar

WARN_FLAGS := -Wall -Wextra -Wpedantic -Werror
OPT_FLAGS ?= -O2
SANITIZE_FLAGS ?=
CFLAGS := -std=c11 $(OPT_FLAGS) $(WARN_FLAGS) $(SANITIZE_FLAGS) $(EXTRA_CFLAGS)
CPPFLAGS := -I$(ROOT)
LDLIBS := -pthread

CORE_SRC := $(ROOT)/time_trust.c
CORE_OBJ := $(ROOT)/time_trust.o
HEADER := $(ROOT)/time_trust.h
CHECK_SRC := time_trust_checks.c
CHECK_OBJ := time_trust_checks.o
MAIN_OBJ := time_trust_main.o
TEST_BIN := time_trust_test
BENCH_BIN := time_trust_bench
DEMO_BIN := time_trust_demo

.PHONY: all test bench demo check run race asan ubsan chrony-bench clean

all: test bench demo

$(CORE_OBJ): $(CORE_SRC) $(HEADER)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(CHECK_OBJ): $(CHECK_SRC) $(HEADER)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(MAIN_OBJ): time_trust_main.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

test: $(TEST_BIN)

$(TEST_BIN): $(CHECK_OBJ) $(MAIN_OBJ) $(CORE_OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS) $(SANITIZE_LDFLAGS)

bench: $(BENCH_BIN)

chrony-bench:
	./run_chrony_bench.sh

$(BENCH_BIN): time_trust_bench.c $(CORE_OBJ) $(HEADER)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ time_trust_bench.c $(CORE_OBJ) \
		$(LDLIBS)

demo: $(DEMO_BIN)

$(DEMO_BIN): time_trust_demo.c $(CORE_OBJ) $(HEADER)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ time_trust_demo.c $(CORE_OBJ) \
		$(LDLIBS)

check: test
	./$(TEST_BIN)

run: check

asan:
	$(MAKE) clean test OPT_FLAGS="-g -O1" \
		SANITIZE_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
		SANITIZE_LDFLAGS="-fsanitize=address,undefined"
	ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
		./$(TEST_BIN)

race:
	$(MAKE) clean test OPT_FLAGS="-g -O1" \
		SANITIZE_FLAGS="-fsanitize=thread -fno-omit-frame-pointer" \
		SANITIZE_LDFLAGS="-fsanitize=thread"
	TSAN_OPTIONS=halt_on_error=1:second_deadlock_stack=1 ./$(TEST_BIN)

clean:
	rm -f $(TEST_BIN) $(BENCH_BIN) $(DEMO_BIN) $(CHECK_OBJ) $(MAIN_OBJ) \
		time_trust_bench.o time_trust_demo.o
	rm -f $(CORE_OBJ)
