@echo off
cl /nologo /O2 /std:c17 /W4 /WX /c example_suite.c /Fo:example_suite.obj
if errorlevel 1 exit /b 1
link /nologo example_suite.obj /OUT:example_suite.exe
if errorlevel 1 exit /b 1
dumpbin /disasm example_suite.obj > example_suite.asm
if errorlevel 1 exit /b 1
example_suite.exe
if errorlevel 1 exit /b 1
python merun_audit.py merun_bench_report.json --manifest-file merun_bench_manifest.json --beacon "merun-public-beacon-2026-12-17" --asm example_suite.asm --isa-funcs popcount_swar fir3_q16_sat_cand popcnt32_swar_1w
