# BootFuzz Makefile
PYTHON ?= python3

.PHONY: help test harness harness-asan asm release lint clean

help:
	@echo "BootFuzz targets:"
	@echo "  make harness       - build scripts/afl_fv_harness (strict warnings)"
	@echo "  make harness-asan  - build scripts/afl_fv_harness with ASan + UBSan"
	@echo "  make asm           - verify assembly sources under payloads/asm/"
	@echo "  make release       - build verified release artifacts under release/"
	@echo "  make test          - run the pytest test suite"
	@echo "  make lint          - run ruff and shellcheck (when installed)"
	@echo "  make clean         - remove build artifacts and caches"

harness:
	bash scripts/build_afl_harness.sh

harness-asan:
	bash scripts/build_afl_harness.sh --sanitizers

asm:
	$(PYTHON) -c "from pathlib import Path; from bootfuzz.asm_loader import load_asm_stub; \
	  [print('[ok]', p, len(load_asm_stub(p, a)), 'bytes') for p, a in [ \
	    ('x86_64/rop_stub.S', 'x86_64'), \
	    ('x86_64/stack_pivot.S', 'x86_64'), \
	    ('x86_64/vmmcall_probe.S', 'x86_64'), \
	    ('i386/mbr_sector.S', 'i386'), \
	    ('i386/option_rom_stub.S', 'i386'), \
	    ('aarch64/nop_ret_stub.S', 'aarch64'), \
	    ('riscv64/nop_ret_stub.S', 'riscv64'), \
	    ('mips/nop_jr_ra_stub.S', 'mips')]]"

release:
	bash scripts/build_release.sh v77

test:
	$(PYTHON) -m pytest tests/ -q

lint:
	@command -v ruff >/dev/null 2>&1 && ruff check bootfuzz/ scripts/ tests/ || echo "[*] ruff not installed; skipping"
	@command -v shellcheck >/dev/null 2>&1 && shellcheck -x deploy.sh scripts/*.sh || echo "[*] shellcheck not installed; skipping"

clean:
	rm -rf scripts/afl_fv_harness scripts/afl_fv_harness.exe *.obj __pycache__ bootfuzz/__pycache__ scripts/__pycache__ tests/__pycache__ .pytest_cache
