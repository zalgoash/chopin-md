import argparse
import pathlib
import struct


def parseMkimg(blob, targetName):
    off = 0
    while off + 0x200 <= len(blob):
        magic, dsize = struct.unpack_from("<II", blob, off)
        if magic != 0x58881688:
            break
        name = blob[off + 8 : off + 40].split(b"\x00", 1)[0].decode("ascii", "replace")
        align = struct.unpack_from("<I", blob, off + 0x44)[0] or 1
        if name == targetName:
            return blob[off + 0x200 : off + 0x200 + dsize]
        step = (0x200 + dsize + align - 1) & ~(align - 1)
        off += step
    raise ValueError(f"mkimg missing {targetName}")


def loadSymbols(path):
    syms = {}
    ranges = []
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        start = int(parts[0], 16)
        end = int(parts[1], 16)
        syms[parts[3]] = (start, end)
        ranges.append((start, end))
    ranges.sort()
    return syms, ranges


def findUnique(blob, pat, start=0, end=None):
    limit = len(blob) if end is None else end
    hits = []
    pos = start
    while True:
        idx = blob.find(pat, pos, limit)
        if idx == -1:
            break
        hits.append(idx)
        pos = idx + 1
    if len(hits) != 1:
        raise ValueError(f"pattern count={len(hits)}")
    return hits[0]


def findZeroCave(blob, minLen, start=0, end=None, align=4, used=None, symRanges=None, baseVa=0, nearVa=None, maxDist=None):
    limit = len(blob) if end is None else end
    occupied = sorted(used or [])
    i = start
    while i < limit:
        if blob[i] != 0:
            i += 1
            continue
        j = i
        while j < limit and blob[j] == 0:
            j += 1
        cand = (i + align - 1) & ~(align - 1)
        if cand + minLen <= j:
            va = baseVa + cand
            distOk = nearVa is None or maxDist is None or abs(va - nearVa) <= maxDist
            if distOk:
                overlap = any(cand < u1 and cand + minLen > u0 for u0, u1 in occupied)
                inSym = False
                if symRanges is not None:
                    for s0, s1 in symRanges:
                        if s0 >= va + minLen:
                            break
                        if s1 > va:
                            inSym = True
                            break
                if not overlap and not inSym:
                    return cand
        i = j
    raise ValueError(f"no zero cave len={minLen}")


class Thumb2:
    @staticmethod
    def bN(pc, target):
        off = target - (pc + 4)
        if off < -2048 or off > 2046 or (off & 1):
            raise ValueError("b.n range")
        return struct.pack("<H", 0xE000 | ((off >> 1) & 0x7FF))

    @staticmethod
    def bCondN(pc, cond, target):
        off = target - (pc + 4)
        if off < -256 or off > 254 or (off & 1):
            raise ValueError("bcond.n range")
        return struct.pack("<H", 0xD000 | ((cond & 0xF) << 8) | ((off >> 1) & 0xFF))

    @staticmethod
    def bCondW(pc, cond, target):
        off = target - (pc + 4)
        if off < -(1 << 20) or off >= (1 << 20) or (off & 1):
            raise ValueError("bcond.w range")
        s = (off >> 20) & 1
        j2 = (off >> 19) & 1
        j1 = (off >> 18) & 1
        imm6 = (off >> 12) & 0x3F
        imm11 = (off >> 1) & 0x7FF
        hw1 = 0xF000 | (s << 10) | ((cond & 0xF) << 6) | imm6
        hw2 = 0x8000 | (j1 << 13) | (j2 << 11) | imm11
        return struct.pack("<HH", hw1, hw2)

    @staticmethod
    def cbz(pc, rn, target):
        off = target - (pc + 4)
        if off < 0 or off > 126 or (off & 1):
            raise ValueError("cbz range")
        imm6 = off >> 1
        return struct.pack("<H", 0xB100 | ((imm6 >> 5) << 9) | ((imm6 & 0x1F) << 3) | rn)

    @staticmethod
    def movImm16(opBase, rd, imm16):
        hw1 = opBase | (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 0xF)
        hw2 = (((imm16 >> 8) & 7) << 12) | (rd << 8) | (imm16 & 0xFF)
        return struct.pack("<HH", hw1, hw2)

    @classmethod
    def movw(cls, rd, imm16):
        return cls.movImm16(0xF240, rd, imm16)

    @classmethod
    def movt(cls, rd, imm16):
        return cls.movImm16(0xF2C0, rd, imm16)

    @staticmethod
    def bl(pc, target):
        off = target - (pc + 4)
        if off < -(1 << 24) or off >= (1 << 24) or (off & 1):
            raise ValueError("bl range")
        s = (off >> 24) & 1
        i1 = (off >> 23) & 1
        i2 = (off >> 22) & 1
        j1 = (~(i1 ^ s)) & 1
        j2 = (~(i2 ^ s)) & 1
        imm10 = (off >> 12) & 0x3FF
        imm11 = (off >> 1) & 0x7FF
        hw1 = 0xF000 | (s << 10) | imm10
        hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | imm11
        return struct.pack("<HH", hw1, hw2)

    @staticmethod
    def decodeBl(pc, hw1, hw2):
        s = (hw1 >> 10) & 1
        imm10 = hw1 & 0x3FF
        j1 = (hw2 >> 13) & 1
        j2 = (hw2 >> 11) & 1
        imm11 = hw2 & 0x7FF
        i1 = (~(j1 ^ s)) & 1
        i2 = (~(j2 ^ s)) & 1
        off = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
        if s:
            off -= 1 << 25
        return (pc + 4 + off) & 0xFFFFFFFF


class NanoMips:
    REG = {"zero": 0, "a0": 4, "a1": 5, "a2": 6, "a3": 7, "s0": 16, "s1": 17}

    @staticmethod
    def bc(pc, target, link=False):
        s = target - (pc + 4)
        if (s & 1) or s < -(1 << 24) or s >= (1 << 24):
            raise ValueError("nanomips bc range")
        hw0 = (0x2A00 if link else 0x2800) | ((s >> 16) & 0x1FF)
        hw1 = (s & 0xFFFE) | ((s >> 24) & 1)
        return struct.pack("<HH", hw0, hw1)

    @classmethod
    def li16u(cls, regName, imm16):
        rt = cls.REG[regName]
        return struct.pack("<HH", rt << 5, imm16)

    @classmethod
    def bgeuc(cls, pc, rtName, rsName, target):
        s = target - (pc + 4)
        if (s & 1) or s < 0 or s >= 0x1000:
            raise ValueError("nanomips bgeuc range")
        rs = cls.REG[rsName]
        rt = cls.REG[rtName]
        return struct.pack("<HH", 0x8800 | (rs << 5) | rt, 0xC000 | (s & 0xFFF))


def buildCsnNullGuard(pc, allocCave, romBlob, syms):
    caveVa = allocCave(pc, 14)
    cave = (
        bytes.fromhex("0096089a23bf")
        + NanoMips.bc(caveVa + 6, pc - 0x1E, link=True)
        + bytes.fromhex("0016131f")
    )
    hook = NanoMips.bc(pc, caveVa)
    return [(caveVa, cave), (pc, hook)]


def buildCsnSizeBound(pc, allocCave, romBlob, syms):
    caveVa = allocCave(pc, 20)
    cave = (
        bytes.fromhex("889a")
        + NanoMips.li16u("a2", 0xFFFF)
        + NanoMips.bgeuc(caveVa + 6, "a2", "a1", caveVa + 16)
        + bytes.fromhex("00948010131f")
        + NanoMips.bc(caveVa + 16, pc + 8)
    )
    hook = NanoMips.bc(pc, caveVa)
    return [(caveVa, cave), (pc, hook)]


def buildErrcLenBound(pc, allocCave, romBlob, syms):
    caveVa = allocCave(pc, 20)
    cave = (
        NanoMips.li16u("a2", 0xFFFF)
        + NanoMips.bgeuc(caveVa + 4, "a2", "a3", caveVa + 12)
        + bytes.fromhex("8010241f73330412")
        + NanoMips.bc(caveVa + 16, pc + 4)
    )
    hook = NanoMips.bc(pc, caveVa)
    return [(caveVa, cave), (pc, hook)]


def buildNrrcLenBound(pc, allocCave, romBlob, syms):
    caveVa = allocCave(pc, 22)
    cave = (
        NanoMips.li16u("a3", 0xFFFF)
        + NanoMips.bgeuc(caveVa + 4, "a3", "a2", caveVa + 14)
        + bytes.fromhex("81d38710241fe333e3b4")
        + NanoMips.bc(caveVa + 18, pc + 4)
    )
    hook = NanoMips.bc(pc, caveVa)
    return [(caveVa, cave), (pc, hook)]


def buildEmmAlgReject(pc, allocCave, romBlob, syms):
    caveVa = allocCave(pc, 18)
    cave = (
        bytes.fromhex("8a980898bd840920")
        + NanoMips.bc(caveVa + 8, pc + 4)
        + bytes.fromhex("e010")
        + NanoMips.bc(caveVa + 14, pc + 0x1A)
    )
    hook = NanoMips.bc(pc, caveVa)
    return [(caveVa, cave), (pc, hook)]

def buildErrcPagingLenBound(pc, allocCave, romBlob, syms):
    caveVa = allocCave(pc, 20)
    cave = (
        NanoMips.li16u("a3", 0xFFFF)
        + NanoMips.bgeuc(caveVa + 4, "a3", "a0", caveVa + 12)
        + bytes.fromhex("8010231fc33330ff")
        + NanoMips.bc(caveVa + 16, pc + 4)
    )
    hook = NanoMips.bc(pc, caveVa)
    return [(caveVa, cave), (pc, hook)]


def buildCsnDecodeNullAbort(pc, allocCave, romBlob, syms):
    csnMemAllocVa, _ = syms["csnMemAlloc"]
    csnDecodeStart, _ = syms["CsnDecodeAlloc"]
    abortVa = csnDecodeStart + 0x58
    abortOff = abortVa - 0x90000000
    if romBlob[abortOff : abortOff + 4] != bytes.fromhex("a0104492"):
        raise ValueError("csnDecode abort mismatch")
    caveVa = allocCave(pc, 16)
    cave = (
        NanoMips.bc(caveVa, csnMemAllocVa, link=True)
        + bytes.fromhex("06ba9010")
        + NanoMips.bc(caveVa + 8, abortVa)
        + NanoMips.bc(caveVa + 12, pc + 4)
    )
    hook = NanoMips.bc(pc, caveVa)
    return [(caveVa, cave), (pc, hook)]

def buildInline(rawBytes):
    def builder(pc, allocCave, romBlob, syms):
        return [(pc, rawBytes)]
    return builder

def buildBcOffset(symbolName, targetDelta, expectTargetHex):
    expTarget = bytes.fromhex(expectTargetHex)

    def builder(pc, allocCave, romBlob, syms):
        symStart, _ = syms[symbolName]
        targetVa = symStart + targetDelta
        targetOff = targetVa - 0x90000000
        if romBlob[targetOff : targetOff + len(expTarget)] != expTarget:
            raise ValueError(f"target mismatch {symbolName}+{targetDelta:#x}")
        return [(pc, NanoMips.bc(pc, targetVa))]

    return builder
    
examplePatches = [
    {
        "name": "csnNullGuard",
        "symbol": "csnMemAlloc",
        "delta": 0x1A,
        "expect": "23bf0096",
        "build": buildCsnNullGuard,
    },
    {
        "name": "csnSizeBound",
        "symbol": "csnMemAlloc",
        "delta": 0x04,
        "expect": "86ba0094",
        "build": buildCsnSizeBound,
    },
    {
        "name": "csnDecodeNullAbortA",
        "symbol": "CsnDecodeAlloc",
        "delta": 0x1A,
        "expect": "002ab804",
        "build": buildCsnDecodeNullAbort,
    },
    {
        "name": "csnDecodeNullAbortB",
        "symbol": "CsnDecodeAlloc",
        "delta": 0x40,
        "expect": "002a9204",
        "build": buildCsnDecodeNullAbort,
    },
    {
        "name": "errcLenBound",
        "symbol": "errc_asn1_decoder",
        "delta": 0x04,
        "expect": "73330412",
        "build": buildErrcLenBound,
    },
    {
        "name": "errcPagingLenBound",
        "symbol": "errc_lcel_paging_asn1_decoder",
        "delta": 0x02,
        "expect": "c33330ff",
        "build": buildErrcPagingLenBound,
    },
    {
        "name": "nrrcLenBound",
        "symbol": "nrrc_asn1_decode",
        "delta": 0x06,
        "expect": "e333e3b4",
        "build": buildNrrcLenBound,
    },
    {
        "name": "nrCipherReject",
        "anchorSymbol": "vgmm_smc_verify_security_mode_command",
        "windowBack": 0x1000,
        "pattern": "0738074800800f30",
        "delta": 0x06,
        "expect": "0f30",
        "build": buildInline(bytes.fromhex("0012")),
    },
    {
        "name": "nrIntegReject",
        "anchorSymbol": "vgmm_smc_verify_security_mode_command",
        "windowBack": 0x1000,
        "pattern": "0738074800801f30",
        "delta": 0x06,
        "expect": "1f30",
        "build": buildInline(bytes.fromhex("0012")),
    },
    {
        "name": "lteRrcCipherReject",
        "symbol": "errc_conn_com_check_null_cipher_algo",
        "delta": 0x04,
        "expect": "9eba1c9a",
        "build": buildInline(bytes.fromhex("029a9cba")),
    },
    {
        "name": "lteRrcIntegReject",
        "symbol": "errc_conn_com_check_null_integrity_algo",
        "delta": 0x1C,
        "expect": "582a78bf",
        "build": buildInline(bytes.fromhex("8010121f")),
    },
    {
        "name": "lteNasAlgReject",
        "symbol": "CEmmSec::chkSelectedAlg()",
        "delta": 0x22,
        "expect": "bd840920",
        "build": buildEmmAlgReject,
    },
    {
        "name": "l4cGsmStrip",
        "symbol": "l4c_rat_mode_validator",
        "delta": 0x6C,
        "expect": "eb605aee7995",
        "build": buildInline(bytes.fromhex("8480fe20251f")),
    },
    {
        "name": "nwselGsmStrip",
        "symbol": "nwsel_search_2g3g_for_ps_rat_lr_cause",
        "delta": 0x3E,
        "expect": "13f2",
        "build": buildInline(bytes.fromhex("12f2")),
    },
    {
        "name": "lteMdtDisable",
        "symbol": "errc_rcm_any_chk_sbp_lte_mdt_supported",
        "delta": 0x00,
        "expect": "e0004466",
        "build": buildInline(bytes.fromhex("8010e0db")),
    },
    {
        "name": "mbmsMdtDisable",
        "symbol": "errc_rcm_any_chk_mbms_mdt_supported",
        "delta": 0x00,
        "expect": "eb607215",
        "build": buildInline(bytes.fromhex("8010e0db")),
    },
    {
        "name": "loggedMdtLocDisable",
        "symbol": "mob_chk_location_valid_logged_mdt",
        "delta": 0x00,
        "expect": "131e0b62",
        "build": buildInline(bytes.fromhex("8010e0db")),
    },
    {
        "name": "immedMdtLocDisable",
        "symbol": "mob_chk_location_valid_immediate_mdt",
        "delta": 0x00,
        "expect": "121e0b62",
        "build": buildInline(bytes.fromhex("8010e0db")),
    },
    {
        "name": "lppNetCapClear",
        "symbol": "ue_network_cap_set_lpp_capability",
        "delta": 0x0E,
        "expect": "0aba",
        "build": buildInline(bytes.fromhex("8010")),
    },
    {
        "name": "lppPosCapZero",
        "symbol": "lpp_init_ue_positioning_capability",
        "delta": 0x2C,
        "expect": "ff2b7bfd81d3",
        "build": buildInline(bytes.fromhex("80108010e010")),
    },
    {
        "name": "lppExtCommonZero",
        "symbol": "lpp_ext_init_ue_capability",
        "delta": 0x28,
        "expect": "81d3",
        "build": buildInline(bytes.fromhex("e010")),
    },
    {
        "name": "lppExtMaskZero",
        "symbol": "lpp_ext_init_ue_capability",
        "delta": 0x36,
        "expect": "8fd3",
        "build": buildInline(bytes.fromhex("e010")),
    },
    {
        "name": "lppExtGnssHaSkip",
        "symbol": "lpp_ext_init_ue_capability",
        "delta": 0x40,
        "expect": "ff2bd1fe",
        "build": buildInline(bytes.fromhex("80108010")),
    },
    {
        "name": "lppExtSrnSkip",
        "symbol": "lpp_ext_init_ue_capability",
        "delta": 0x44,
        "expect": "ff2b47ff",
        "build": buildInline(bytes.fromhex("80108010")),
    },
    {
        "name": "lppExtSensorZero",
        "symbol": "lpp_ext_init_sensor_support_capability",
        "delta": 0x1A,
        "expect": "01d3",
        "build": buildInline(bytes.fromhex("c010")),
    },
    {
        "name": "errcEcidReject",
        "symbol": "errc_mob_rpt_ecid_req_hdlr",
        "delta": 0x0A,
        "expect": "e1600020",
        "build": buildBcOffset("errc_mob_rpt_ecid_req_hdlr", 0x90, "0c7e83d2"),
    },
    {
        "name": "errcOtdoaReject",
        "symbol": "errc_mob_rpt_otdoa_req_hdlr",
        "delta": 0x02,
        "expect": "6b62ba3f5195",
        "build": buildBcOffset("errc_mob_rpt_otdoa_req_hdlr", 0xEA, "81d28010"),
    },
]


def resolvePatchPc(romBlob, syms, spec, romBase):
    if "symbol" in spec:
        symStart, _ = syms[spec["symbol"]]
        return symStart + spec["delta"]
    anchorStart, _ = syms[spec["anchorSymbol"]]
    winStart = (anchorStart - spec["windowBack"]) - romBase
    winEnd = anchorStart - romBase
    hit = findUnique(romBlob, bytes.fromhex(spec["pattern"]), winStart, winEnd)
    return romBase + hit + spec["delta"]


def buildPatchTable(romBlob, syms, symRanges, specs, romBase=0x90000000):
    usedCaves = []

    def allocCave(callerVa, size):
        off = findZeroCave(
            romBlob,
            size,
            start=0x4000,
            end=0x01812280,
            align=2,
            used=usedCaves,
            symRanges=symRanges,
            baseVa=romBase,
            nearVa=callerVa,
            maxDist=0x00FF0000,
        )
        usedCaves.append((off, off + size))
        return romBase + off

    writes = []
    for spec in specs:
        pc = resolvePatchPc(romBlob, syms, spec, romBase)
        off = pc - romBase
        exp = bytes.fromhex(spec["expect"])
        if romBlob[off : off + len(exp)] != exp:
            raise ValueError(f"expect mismatch {spec['name']} @ {pc:#x}")
        writes.extend(spec["build"](pc, allocCave, romBlob, syms))

    table = bytearray()
    for va, data in writes:
        table += struct.pack("<II", va - romBase, len(data))
        table += data
        if len(data) & 3:
            table += b"\x00" * (4 - (len(data) & 3))
    table += struct.pack("<I", 0)
    banner = f"[chopin-md] md1rom patched ({len(writes)} records) @ 0x%x\n\x00".encode("ascii")
    table += banner
    return bytes(table), len(writes)


def discoverLkHooks(lkImg, tableLen, lkBase=0x48200000):
    f1Off = findUnique(lkImg, bytes.fromhex("6bb92e4b7b441b68012b"))
    f1BrOff = f1Off
    f1FlagOff = f1Off + 2
    f1Ret0Off = findUnique(lkImg, bytes.fromhex("002002b0bde8f081"), f1Off, f1Off + 0x40)
    f1VerifyOff = f1Ret0Off + 8
    f1AssertOff = findUnique(lkImg, bytes.fromhex("7f23009479447a44"), f1Off, f1Off + 0x100)
    f1StubOff = f1AssertOff - 0x14

    f2ChkOff = findUnique(lkImg, bytes.fromhex("3a4b7b441b68012b3fd0"))
    f2BrOff = f2ChkOff + 8
    f2RetOff = findUnique(lkImg, bytes.fromhex("03b0bde8f083"), f2BrOff, f2BrOff + 0x50)
    f2P1Off = f2BrOff + 4 + (0x3F * 2)
    f2AssertOff = findUnique(lkImg, bytes.fromhex("c423009479447a44"), f2P1Off, f2P1Off + 0x60)
    f2P2Off = f2AssertOff - 0x12

    blHw1, blHw2 = struct.unpack_from("<HH", lkImg, f2P1Off + 4)
    dprintfVa = Thumb2.decodeBl(lkBase + f2P1Off + 4, blHw1, blHw2)

    tableOff = findZeroCave(lkImg, tableLen, start=0xA0000, align=4)
    tableVa = lkBase + tableOff

    def addrOf(off):
        return lkBase + off

    f1Br = Thumb2.bN(addrOf(f1BrOff), addrOf(f1StubOff))
    f1Stub = (
        bytes.fromhex("002b")
        + Thumb2.bCondW(addrOf(f1StubOff) + 2, 0, addrOf(f1FlagOff))
        + bytes.fromhex("2868")
        + Thumb2.movw(1, 0x646D)
        + Thumb2.movt(1, 0x7231)
        + bytes.fromhex("8842")
        + Thumb2.bCondN(addrOf(f1StubOff) + 18, 0, addrOf(f1Ret0Off))
        + Thumb2.bN(addrOf(f1StubOff) + 20, addrOf(f1VerifyOff))
    )

    f2Br = Thumb2.bN(addrOf(f2BrOff), addrOf(f2P1Off))
    f2P1 = (
        Thumb2.movw(2, tableVa & 0xFFFF)
        + Thumb2.movt(2, (tableVa >> 16) & 0xFFFF)
        + bytes.fromhex("52f8040b")
        + Thumb2.cbz(addrOf(f2P1Off) + 12, 0, addrOf(f2P2Off) + 16)
        + bytes.fromhex("52f8041b284400238b42")
        + Thumb2.bCondN(addrOf(f2P1Off) + 24, 2, addrOf(f2P2Off) + 6)
        + bytes.fromhex("d45c")
        + Thumb2.bN(addrOf(f2P1Off) + 28, addrOf(f2P2Off))
    )
    f2P2 = (
        bytes.fromhex("c4540133")
        + Thumb2.bN(addrOf(f2P2Off) + 4, addrOf(f2P1Off) + 22)
        + bytes.fromhex("033121f003010a44")
        + Thumb2.bN(addrOf(f2P2Off) + 14, addrOf(f2P1Off) + 8)
        + bytes.fromhex("10462946")
        + Thumb2.bl(addrOf(f2P2Off) + 20, dprintfVa)
        + Thumb2.bN(addrOf(f2P2Off) + 24, addrOf(f2RetOff))
    )

    if len(f1Stub) > 32 or len(f2P1) > 30 or len(f2P2) > 32:
        raise ValueError("lk slot overflow")

    return [
        (addrOf(f1BrOff), f1Br),
        (addrOf(f1StubOff), f1Stub),
        (addrOf(f2BrOff), f2Br),
        (addrOf(f2P1Off), f2P1),
        (addrOf(f2P2Off), f2P2),
        (tableVa, None),
    ]


def emitModule(dramRecords, tableBytes, outPath):
    lines = [
        'id = "50-md-guard"',
        'name = "MT6891/chopin RAM-only md1rom patch-table loader"',
        "enabled = true",
        "",
    ]
    for addr, payload in dramRecords:
        data = tableBytes if payload is None else payload
        lines.extend(["[[dram]]", f"addr = {addr:#x}", f'write = "{data.hex()}"', ""])
    pathlib.Path(outPath).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(outPath).write_text("\n".join(lines), encoding="utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lk", required=True)
    ap.add_argument("--rom", required=True)
    ap.add_argument("--symbols", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    lkImg = parseMkimg(pathlib.Path(args.lk).read_bytes(), "lk")
    romBlob = pathlib.Path(args.rom).read_bytes()
    syms, symRanges = loadSymbols(args.symbols)

    tableBytes, recCount = buildPatchTable(romBlob, syms, symRanges, examplePatches)
    dramRecords = discoverLkHooks(lkImg, len(tableBytes))
    emitModule(dramRecords, tableBytes, args.out)
    print(f"wrote {args.out}: records={recCount} table={len(tableBytes)}B")


if __name__ == "__main__":
    main()