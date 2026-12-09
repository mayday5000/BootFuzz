# BootFuzz Makefile
# All tools are Python / shell scripts under scripts/

.PHONY: help test
help:
	@echo "BootFuzz targets:"
	@echo "  make test    - run a quick smoke test of the Python tools"

test:
	python3 -m pytest tests/ -q
