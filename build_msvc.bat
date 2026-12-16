@echo off
cl /nologo /O2 /std:c17 /W4 example_suite.c /Fe:example_suite.exe
if errorlevel 1 exit /b 1
example_suite.exe
if errorlevel 1 exit /b 1
python merun_audit.py merun_bench_report.json --manifest-file merun_bench_manifest.json --beacon "merun-public-beacon-2026-12-16"
