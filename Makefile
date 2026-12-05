PY ?= python3
export PYTHONPATH := $(CURDIR)/python

.PHONY: test pytest ctest typecheck sim sim-quick plan plan-check check clean

test: pytest ctest

pytest:
	$(PY) -m pytest -q

ctest:
	$(MAKE) -C tee/ledger test

typecheck:
	$(CC) -fsyntax-only -std=c11 -Wall -Wextra -Werror -Itee/stubs -Itee/ta/include -Itee/ledger tee/ta/nocturne_ta.c
	$(CC) -fsyntax-only -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -Itee/stubs tee/host/nocturne_ledger_client.c

sim:
	$(PY) -m nocturne.simulate --compare-plain

sim-quick:
	$(PY) -m nocturne.simulate --quick

plan:
	$(PY) scripts/plan_deployment.py > docs/PARAMETERS.md

plan-check:
	$(PY) scripts/plan_deployment.py | diff -u docs/PARAMETERS.md -

check: test typecheck plan-check

clean:
	$(MAKE) -C tee/ledger clean
	rm -rf .pytest_cache python/nocturne/__pycache__ tests/__pycache__
