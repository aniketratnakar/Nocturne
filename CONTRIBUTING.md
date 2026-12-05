# Contributing

Lunashard is proprietary software (see [LICENSE](LICENSE)). Outside contributions are accepted only by arrangement with the owner, Aniket Ratnakar. If you'd like to contribute, open an issue or contact [@aniketratnakar](https://github.com/aniketratnakar) first. The most useful areas right now are roadmap milestones M1 (OP-TEE in CI) and M2 (networked transport); see [docs/ROADMAP.md](docs/ROADMAP.md).

## Ground rules

* **Math and code stay in sync.** Each section of `docs/WHITEPAPER.md` names the module that implements it. If you change one, change the other. `docs/PARAMETERS.md` is generated (`make plan`), so don't edit it by hand. CI fails if it's stale.
* **Security-relevant changes need a test that fails without them.** That covers anything in `secagg.py`, `dp.py`, `attestation.py`, `tz_ledger.py`, `verity.py` and `tee/`.
* **The C ledger and `tz_ledger.py` must stay byte-compatible.** `tests/test_attestation_ledger.py::test_c_ledger_matches_python` enforces this.
* **No new runtime dependencies** in `python/lunashard/` beyond NumPy and `cryptography` without discussion.
* C follows the Linux kernel style (tabs, 100 columns), C11, and builds cleanly with `-Wall -Wextra -Werror` under GCC and Clang.

## Running checks locally

```bash
make check     # tests, C sanitizers, TA type-check, docs freshness
```

Submitting a contribution grants the owner the rights described in Section 4 of [LICENSE](LICENSE).
