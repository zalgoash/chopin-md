# chopin-md

Load volatile nanoMIPS patches into the MediaTek MT6891 (`chopin`) modem firmware (`md1rom`) in DRAM at boot via `bromject`, with zero UFS writes.

[![License: GPL v3](https://img.shields.io/badge/License-GPL_3.0-0060DF?style=flat&logo=gnu&logoColor=white&labelColor=202124)](https://www.gnu.org/licenses/gpl-3.0)

Stock `md1img_b` and `lk_b` partitions remain untouched on UFS. The `bromject` `[[dram]]` trampoline patches `lk` in DRAM before ATF transfer: `ccci_ld_md_sec` bypasses certificate and hash verification for `md1rom` only, runs a byte-level patch table against `md1rom` at `0xe0000000` before `arch_clean_invalidate_cache_range` and `emi_mpu_set_protection`, and logs execution to `/proc/pl_lk`.

## Tested Hardware & Addresses

- Device: Poco X3 GT (`chopin`, MT6891, MIUI 14, kernel `4.14.357-openela`)
- Modem build: `MOLY.NR15.R3.TC8.PR2.SP.V3.P2` (`md1rom` loaded at `0xe0000000`, size `0x0208e3c0`)
- LK verification targets: `ccci_ld_md_sec` (`0x48257ec4`, `0x48258000`), `dprintf` (`0x482418a8`), `.rodata` table cave (`0x482a4c3c`)
- Default example patch set (27 policies, 35 table records):
  - `csnNullGuard`, `csnSizeBound`: post-allocation `NULL` guard before `memset` and `<= 0xffff` allocation cap in `csnMemAlloc`
  - `csnDecodeNullAbortA`, `csnDecodeNullAbortB`: branch to `longjmp` abort in `CsnDecodeAlloc` when `csnMemAlloc` returns `NULL`
  - `errcLenBound`, `errcPagingLenBound`: `<= 0xffff` PDU length bounds in `errc_asn1_decoder` and `errc_lcel_paging_asn1_decoder` (closes `<< 3` overflow and `uint16_t` loop hang)
  - `nrrcLenBound`: `<= 0xffff` PDU length bound in `nrrc_asn1_decode`
  - `nrCipherReject`, `nrIntegReject`: reject `NEA0` and `NIA0` in 5G NAS `SecurityModeCommand` (`vgmm`)
  - `lteRrcCipherReject`, `lteRrcIntegReject`: reject `EEA0` and `EIA0` in 4G RRC `SecurityModeCommand` (`errc`)
  - `lteNasAlgReject`: reject `EEA0` and `EIA0` in 4G NAS (`CEmmSec::chkSelectedAlg`)
  - `l4cGsmStrip`, `nwselGsmStrip`: strip `GSM` (`0x01`) bit from RAT selection and `2G/3G` PS search
  - `lteMdtDisable`, `mbmsMdtDisable`, `loggedMdtLocDisable`, `immedMdtLocDisable`: disable LTE/MBMS MDT support and invalidate logged/immediate MDT `LocationInfo`
  - `lppNetCapClear`, `lppPosCapZero`: clear `LPP` capability bits in UE Network Capability and zero `A-GNSS`/`OTDOA`/`E-CID` positioning flags
  - `lppExtCommonZero`, `lppExtMaskZero`, `lppExtGnssHaSkip`, `lppExtSrnSkip`, `lppExtSensorZero`: zero OMA `LPPe` positioning flags (`HA-GNSS`, `SRN`, `Sensor`)
  - `errcEcidReject`, `errcOtdoaReject`: reject incoming LTE `E-CID` and `OTDOA` measurement requests

## Files

- `md_patch.py`: Python 3 stdlib LK hook discoverer, Thumb-2/nanoMIPS encoder, and `bromject` `module.toml` generator (decoupled from `examplePatches`)

## Build Module

```sh
python3 md_patch.py \
  --lk ./lk_b.bin \
  --rom ./md1rom.bin \
  --symbols ./md1_symbols.tsv \
  --out ./mods/50-md-guard/module.toml
```

## Dry-Run & Boot

```sh
python3 bromject.py --modules ./mods dry-run --preloader ./preloader_raw_b.bin
python3 bromject.py --modules ./mods boot --preloader ./preloader_raw_b.bin
```

## Verify

```sh
adb root
adb shell 'grep -iE "chopin-md|md1dsp|ccci-on" /proc/pl_lk'
adb shell 'cat /sys/kernel/ccci/boot; getprop gsm.version.baseband'
```

## Observed Results

- `/proc/pl_lk`: `[chopin-md] md1rom patched (35 records) @ 0xe0000000`
- `md1dsp` stock SBC verification preserved in LK alongside patched `md1rom`
- `/sys/kernel/ccci/boot`: `md1:4` (`MOLY.NR15.R3.TC8.PR2.SP.V3.P2`)

## Notes & Limits

- Requires `bromject` and device-pulled `lk_b.bin`, `md1rom.bin`, `md1_symbols.tsv`, and `preloader` binaries; no proprietary firmware is distributed in this repository.
- Rejecting `EEA0` and `EIA0` unconditionally blocks unauthenticated emergency attach (`112`/`911`) on LTE when no security context exists.
- Disabling `LPP`/`LPPe`/`OTDOA`/`E-CID` restricts network-side positioning to serving-cell granularity, including during emergency calls.
- Disabling `GSM` (`0x01`) yields `No Service` in areas lacking 4G/5G coverage rather than falling back to 2G.
- Normal reboot without `bromject` restores stock modem behavior immediately.