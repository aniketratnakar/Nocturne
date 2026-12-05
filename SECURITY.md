# Security policy

Lunashard is a research reference implementation. It hasn't been audited. Don't deploy it to protect real users' data without an independent review of the protocol, the TA and your hardware's TrustZone/pKVM configuration.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's "Report a vulnerability" (private security advisory) on this repository, rather than in a public issue. Include a description, the affected component (protocol, `python/lunashard/*`, `tee/*`, `vm/*`), and a proof of concept if you have one.

## Scope and assumptions

The threat model is in [docs/WHITEPAPER.md §3](docs/WHITEPAPER.md#3-threat-model). In short:

* **In scope:** anything that lets the assimilator learn more than DP-noised bucket sums; lets a device exceed its privacy budget or vote twice; lets unattested or tampered code contribute; or lets a broken-TEE device exceed the influence bounds of §8.
* **Assumed:** correct BootROM/fuses, TF-A, OP-TEE OS, pKVM and pvmfw; RPMB available for Tier-A/B devices; standard cryptographic hardness (X25519/DDH, Ed25519, ECDSA-P256, SHA-256, ChaCha20, AES-GCM).
* **Known limitations:** see whitepaper §16, for example robustness fails once more than B/2 broken-TEE devices land in one shard-round, and side channels on Tier-B hosts.

## Development keys

`tee/ta` builds with OP-TEE's default TA signing key unless you configure your own. The simulator generates throwaway keys. Never ship either.
