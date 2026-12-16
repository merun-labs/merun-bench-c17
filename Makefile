CC ?= cc
CFLAGS ?= -O2 -std=c17 -Wall -Wextra -pthread
LDFLAGS ?= -lm -pthread
PYTHON ?= python3

all: example_suite

example_suite: example_suite.c merun_bench.h
	$(CC) $(CFLAGS) example_suite.c -o example_suite $(LDFLAGS)

test: example_suite
	./example_suite
	$(PYTHON) merun_audit.py merun_bench_report.json --manifest-file merun_bench_manifest.json --beacon "merun-public-beacon-2026-12-16"

clean:
	rm -f example_suite example_suite.exe example_suite.obj merun_bench_report.json merun_bench_manifest.json

.PHONY: all test clean
