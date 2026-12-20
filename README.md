# mtksafe peek

A read-only MediaTek partition table inspector. Point it at a GPT image or at
`mtk.py printgpt` output and it shows every partition with its size and a
conservative risk tier - so before you flash anything, you know which
partitions you can never get back.

It never talks to a device. Zero dependencies. Python 3.10+.

```
$ python3 mtksafe_peek.py examples/gpt-example.txt
  #  name                         size      offset  tier
------------------------------------------------------------------
  1  preloader                256.0 KB         0x0  brick
  2  lk                       512.0 KB     0x40000  brick
  3  boot                      32.0 MB     0xc0000  firmware
  4  recovery                  32.0 MB   0x20c0000  firmware
  5  nvram                     80.0 MB   0x40c0000  identity
  6  nvdata                    32.0 MB   0x90c0000  identity
  7  persist                   48.0 MB   0xb0c0000  identity
  8  protect1                   8.0 MB   0xe0c0000  identity
  9  seccfg                   512.0 KB   0xe8c0000  identity
 10  super                      2.0 GB   0xe940000  firmware
 11  userdata                   1.0 GB  0x89440000  user

identity: nvram, nvdata, persist, protect1, seccfg
          unique per-device data - a wrong write may be unrecoverable
   brick: preloader, lk
          early boot chain - a bad write can stop the phone booting
```

## Usage

```bash
# from a raw GPT image saved by mtkclient (`mtk.py gpt <dir>`)
python3 mtksafe_peek.py gpt.bin

# from the text table (`mtk.py printgpt > gpt.txt`)
python3 mtksafe_peek.py gpt.txt

# machine readable
python3 mtksafe_peek.py gpt.bin --json
```

## What the tiers mean

| tier | meaning |
|---|---|
| `identity` | unique per-device data (IMEI, radio calibration, MAC, DRM keys, lock state). No stock firmware can regenerate it. Back it up. |
| `brick` | early boot chain. A bad write can leave the phone unable to boot. BROM usually saves you - usually. |
| `firmware` | reflashable system images |
| `user` | user data |
| `unknown` | not recognised. Treated as dangerous until proven otherwise - never as safe. |

## The rule behind the tool

> No write without a verified backup of the partition being written.

peek only shows the table. The full MTK SafeKit adds the rest of the
workflow: SHA-256 sealed backup manifests, coverage audits against the GPT,
and restores that refuse to run without a verified backup and an explicit
confirmation token - plus a 12-chapter field guide covering the backup
workflow, verification, the danger map and an unbrick playbook.

<!-- STORE-LINK -->

## License

MIT - see [LICENSE](LICENSE).
