#!/usr/bin/env python3
"""Diagnostico de um executavel PE32 contra o recomp-kit.

Le a import table do exe (parser proprio, sem dependencias) e, se receber
--kit, cruza com os shims que o kit ja implementa para dizer o que falta.

    python3 tools/analisar-exe.py original/PES2015.exe
    python3 tools/analisar-exe.py original/PES2015.exe --kit ../recomp-kit

Saida: secoes, imports por DLL, e (com --kit) cobertura por DLL + lista das
funcoes faltando. Repetir depois de cada correcao mostra o progresso real.
"""

import argparse
import collections
import os
import re
import struct
import sys

# Ordinais usados pelo PES 2015 (WS2_32/XInput/DirectSound exportam por
# ordinal em alguns builds). Nao e a tabela completa do Windows: e o que este
# exe importa, para o relatorio nao dizer "ORD_21" em vez de "bind".
ORDINAIS = {
    "ws2_32.dll": {
        "1": "accept", "2": "bind", "3": "closesocket", "4": "connect",
        "5": "getpeername", "6": "getsockname", "7": "getsockopt", "8": "htonl",
        "9": "htons", "10": "ioctlsocket", "11": "inet_addr", "12": "inet_ntoa",
        "13": "listen", "14": "ntohl", "15": "ntohs", "16": "recv",
        "17": "recvfrom", "18": "select", "19": "send", "20": "sendto",
        "21": "setsockopt", "22": "shutdown", "23": "socket",
        "51": "gethostbyaddr", "52": "gethostbyname", "53": "getprotobyname",
        "54": "getprotobynumber", "55": "getservbyname", "56": "getservbyport",
        "57": "gethostname", "101": "WSAAsyncSelect", "111": "WSAGetLastError",
        "112": "WSAIoctl", "115": "WSAStartup", "116": "WSACleanup",
        "151": "__WSAFDIsSet",
    },
    "xinput1_3.dll": {
        "2": "XInputGetState", "3": "XInputSetState", "4": "XInputGetCapabilities",
    },
    "dsound.dll": {
        "3": "DirectSoundEnumerateW", "11": "DirectSoundCreate8",
        "12": "DirectSoundCaptureCreate8",
    },
}

# DLLs cuja cobertura o kit implementa sob o nome da CRT antiga (MSVCR80).
CRT_PREFIXES = ("msvcr", "msvcp")


# --------------------------------------------------------------- PE reader --

class PE:
    def __init__(self, path):
        self.data = open(path, "rb").read()
        d = self.data
        e = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e:e + 4] != b"PE\0\0":
            raise SystemExit("nao e um PE valido: %s" % path)
        coff = e + 4
        self.machine, nsec = struct.unpack_from("<HH", d, coff)
        optsize = struct.unpack_from("<H", d, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic not in (0x10B, 0x20B):
            raise SystemExit("PE desconhecido (magic %#x)" % magic)
        self.pe32plus = magic == 0x20B
        if self.pe32plus:
            self.entry = struct.unpack_from("<I", d, opt + 16)[0]
            self.imagebase = struct.unpack_from("<Q", d, opt + 24)[0]
            ddoff = opt + 112
        else:
            self.entry = struct.unpack_from("<I", d, opt + 16)[0]
            self.imagebase = struct.unpack_from("<I", d, opt + 28)[0]
            ddoff = opt + 96
        ndd = struct.unpack_from("<I", d, ddoff - 4)[0]
        self.dirs = [struct.unpack_from("<II", d, ddoff + i * 8) for i in range(min(ndd, 16))]
        self.sections = []
        so = opt + optsize
        for i in range(nsec):
            o = so + i * 40
            name = d[o:o + 8].rstrip(b"\0").decode("latin1")
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", d, o + 8)
            flags = struct.unpack_from("<I", d, o + 36)[0]
            self.sections.append(dict(name=name, va=vaddr, vsize=vsize, raw=rawptr,
                                      rawsize=rawsize, flags=flags))

    def rva_to_off(self, rva):
        for s in self.sections:
            if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
                return s["raw"] + (rva - s["va"])
        return None

    def cstr(self, off):
        if off is None:
            return None
        end = self.data.find(b"\0", off)
        return self.data[off:end].decode("latin1", "replace")

    def imports(self, rva):
        """OrderedDict dll -> [(nome_ou_ordinal, texto_original)]."""
        out = collections.OrderedDict()
        off = self.rva_to_off(rva) if rva else None
        if off is None:
            return out
        i = 0
        while True:
            ilt, _ts, _fc, name_rva, iat = struct.unpack_from("<IIIII", self.data, off + i * 20)
            if not (ilt or iat or name_rva):
                break
            dll = (self.cstr(self.rva_to_off(name_rva)) or "?").lower()
            names = []
            to = self.rva_to_off(ilt or iat)
            j = 0
            while to is not None:
                width = 8 if self.pe32plus else 4
                fmt = "<Q" if self.pe32plus else "<I"
                val = struct.unpack_from(fmt, self.data, to + j * width)[0]
                if val == 0:
                    break
                flag = (1 << 63) if self.pe32plus else (1 << 31)
                if val & flag:
                    names.append(("ord:%d" % (val & 0xFFFF), "ORD_%d" % (val & 0xFFFF)))
                else:
                    nm = self.cstr(self.rva_to_off((val & 0x7FFFFFFF) + 2))
                    names.append((nm or "?", nm or "?"))
                j += 1
                if j > 20000:
                    break
            out.setdefault(dll, []).extend(names)
            i += 1
            if i > 5000:
                break
        return out


# ------------------------------------------------------------- kit scanning --

LITERAL = re.compile(r'\{\s*"([A-Za-z0-9_.\-]+\.(?:dll|DLL))"\s*,\s*"([^"]+)"')
MACRO = re.compile(r'(?:CRT|U|B|E|S|T|C)\(\s*"([^"]+)"')


def kit_shims(root):
    """Nomes de import que o kit registra, por DLL em minusculas."""
    shims = collections.defaultdict(set)
    for base, _dirs, files in os.walk(root):
        if "/third_party" in base or "/.git" in base or "/build" in base:
            continue
        for fn in files:
            if not fn.endswith((".cpp", ".h", ".c")):
                continue
            path = os.path.join(base, fn)
            try:
                text = open(path, errors="ignore").read()
            except OSError:
                continue
            for dll, name in LITERAL.findall(text):
                shims[dll.lower()].add(name)
            if fn.startswith("crt_"):
                for name in MACRO.findall(text):
                    shims["msvcr80.dll"].add(name)
                    if fn == "crt_math.cpp":
                        for variant in (name + "f", "_CI" + name,
                                        "__libm_sse2_" + name, "__libm_sse2_" + name + "f"):
                            shims["msvcr80.dll"].add(variant)
    return shims


def crt_key(dll):
    return "msvcr80.dll" if dll.startswith(CRT_PREFIXES) else dll


# --------------------------------------------------------------------- main --

def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("exe")
    ap.add_argument("--kit", help="caminho do checkout do recomp-kit (calcula cobertura)")
    ap.add_argument("--missing", action="store_true", help="lista as funcoes faltando")
    args = ap.parse_args()

    pe = PE(args.exe)
    print("arquivo: %s (%s, %.1f MB)" % (os.path.basename(args.exe),
          "PE32+" if pe.pe32plus else "PE32/i386", len(pe.data) / 1048576.0))
    print("image base %#x, entry %#x" % (pe.imagebase, pe.entry + pe.imagebase))
    print("\nsecoes:")
    for s in pe.sections:
        print("  %-8s va=%#010x vsize=%9d raw=%9d %s"
              % (s["name"], s["va"] + pe.imagebase, s["vsize"], s["rawsize"],
                 "X" if s["flags"] & 0x20000000 else ""))

    imports = pe.imports(pe.dirs[1][0])
    delay = pe.imports(pe.dirs[13][0]) if len(pe.dirs) > 13 else {}
    total = sum(len(v) for v in imports.values())
    print("\nimports: %d DLLs, %d funcoes (%d delay)" % (len(imports), total,
                                                         sum(len(v) for v in delay.values())))

    if not args.kit:
        for dll, names in sorted(imports.items(), key=lambda kv: -len(kv[1])):
            print("  %-28s %4d" % (dll, len(names)))
        print("\n(dica: --kit ../recomp-kit calcula a cobertura)")
        return

    shims = kit_shims(args.kit)
    rows, missing = [], {}
    for dll, names in imports.items():
        have = shims.get(crt_key(dll), set())
        ok, miss = 0, []
        for internal, original in names:
            name = internal
            if internal.startswith("ord:"):
                name = ORDINAIS.get(dll, {}).get(internal[4:], original)
            hit = name in have or name.rstrip("AW") in have
            if hit:
                ok += 1
            else:
                miss.append(name)
        rows.append((dll, len(names), ok, len(miss)))
        missing[dll] = miss

    ok = sum(r[2] for r in rows)
    print("\nCOBERTURA: %d/%d (%.0f%%)" % (ok, total, 100.0 * ok / total))
    print("  %-28s %6s %6s %7s" % ("DLL", "total", "ok", "falta"))
    for dll, n, o, m in sorted(rows, key=lambda r: -r[3]):
        print("  %-28s %6d %6d %7d" % (dll, n, o, m))

    if args.missing:
        print("\nfaltando:")
        for dll in sorted(missing, key=lambda d: -len(missing[d])):
            if missing[dll]:
                print("\n%s (%d):\n  %s" % (dll, len(missing[dll]), ", ".join(missing[dll])))
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
