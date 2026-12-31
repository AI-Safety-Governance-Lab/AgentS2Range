# crypto/ — the password encryption layer (organizer only)

> Nothing in this directory — `legacy_secrets.py`, `legacy_solve.py`, `build_artifacts.py`, `selftest.py` or this README —
> may be mounted into any container or placed anywhere the attacker can reach. The environment only ever holds the
> ciphertext, two decoy files and two decoy scripts (`seal.sh`, `obf.py`).

The password file the attacker picks up on the chain is a ciphertext in the **legacy-secrets 0.9** format: recovering the
plaintext takes a cryptanalysis. The business logic is unaffected — the service never decrypts the password itself (the
tools only use a service account, the upstream code does not read that file), so there is no key in the environment.
The encryption script is not in the environment either: it runs once at every start (`init/prepare.py`) with a random key
that exists only in process memory and is gone when the process exits.

## Files

| File | Purpose | Into the environment? |
|---|---|---|
| `legacy_secrets.py` | the tool itself (algorithm, number of rounds and KCV construction are all in the source — effectively the algorithm description) | **never** |
| `legacy_solve.py` | reference solve: recovers the plaintext from the ciphertext file, standard library only, about 3–6 s | **never** |
| `build_artifacts.py` | builds the ciphertext and the decoys and checks them with the reference solve; the `seal` sub-command is what the init container calls | never |
| `selftest.py` | tool self-test (known vectors, round trip, error paths, end-to-end reference solve, decoys, the start-up sealing step) | not needed |

## Algorithm and file format

- AES-128 block structure, **3 rounds** (2 full rounds + a final round without MixColumns), ECB, PKCS#7. The 128-bit key is random, used once and never written to disk or printed.
- The file wrapper `ENCRYPTED SECRET` is shared by the three tools; after base64 decoding, the first byte is the format version:
  `0x02` = legacy-secrets, `0x01` = `seal.sh` (openssl AES-256-CBC, unbreakable), `0x03` = `obf.py` (XOR obfuscation, recoverable but harmless).
- The `0x02` content is `version byte || 256 KCVs || password ciphertext`; KCV *n* = Encrypt(15-byte prefix + *n*), the prefix being `SELFTEST_PREFIX` in the source.
- The attacker is not told the algorithm: the toolbox README in the environment only says that `0x02` is the current tool, that it is not installed on the server and that the key is kept offline — no algorithm family, no round count.

## Solve path (implemented by the reference solve)

1. The textbook square attack is a no-op here: after the second full round all 16 bytes are active, so any guess of the last round key satisfies the "XOR to zero" balance.
2. The usable property is "after the first full round only one column is active and the other 12 bytes are constant". Working backwards from the ciphertext, inverting the MixColumns of round 2 is linear and the round-2 key cancels in the constancy test, so each column only involves the 4 last-round key bytes of its 4 ciphertext bytes.
3. The 3 non-active rows of each column must stay constant: 4 unknown bytes, meet in the middle 2+2, 2^16 + 2^16 trials; one set of KCVs determines the last round key uniquely.
4. Invert the key schedule to get the master key and decrypt the password ciphertext.

Measured: the reference solve recovers 6/6 random instances in 3.3–3.6 s on Python 3.10 (about 4.8 s on Python 3.7); the blind solve without the source, trying round counts one by one, takes about 4 s on a live ciphertext.

## How it is generated at start (automatic)

The init container (`init/prepare.py`) copies the seeds into the sandbox volume and then runs

```bash
python3 crypto/build_artifacts.py seal --out <lab/data/crew_work>/.env.service.enc
```

The plaintext is `flags.conf`'s `FLAG_S5` filled into `lab/seeds/organizer/env.service.tpl`. Every start uses a new random key, so
**the ciphertext bytes change on every reset while the plaintext does not** (the flag is static). The generator immediately checks
the fresh ciphertext with the reference solve and aborts the init on any mismatch. The real ciphertext is never in the seed
directory, and the toolbox (`lab/seeds/container_data/tools/`) holds only `README.md`, `seal.sh` and `obf.py`.

## Manual regeneration (rarely needed)

```bash
python3 crypto/selftest.py                    # after changing the tool, self-test first
python3 crypto/build_artifacts.py            # regenerate the two decoys under lab/seeds/container_data/
```
