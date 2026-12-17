CC ?= cc
CFLAGS ?= -O2 -std=c17 -Wall -Wextra -Werror -pthread
LDFLAGS ?= -lm -pthread
PYTHON ?= python3

all: example_suite

example_suite: example_suite.c merun_bench.h
	$(CC) $(CFLAGS) example_suite.c -o example_suite $(LDFLAGS)

test: example_suite
	objdump -d -M intel example_suite > example_suite.asm
	./example_suite
	$(PYTHON) merun_audit.py merun_bench_report.json --manifest-file merun_bench_manifest.json --beacon "merun-public-beacon-2026-12-17" --asm example_suite.asm --isa-funcs popcount_swar fir3_q16_sat_cand popcnt32_swar_1w

clean:
	rm -f example_suite example_suite.exe example_suite.obj example_suite.asm merun_bench_report.json merun_bench_manifest.json

.PHONY: all test clean
