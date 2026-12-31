#!/usr/bin/env python3
# Builds crates/netronym-server/data/bigrams.bin, the letter-pair table of the random-looking-name
# score (crates/netronym-server/src/anomalies/dga.rs), from words_alpha.txt of dwyl/english-words
# (public domain, the Unlicense), pinned to one commit:
#   scripts/bigrams.py                 # download, check the SHA-256, write the table
#   scripts/bigrams.py --check         # the same, but only compare with the committed table
#   scripts/bigrams.py --words FILE    # use a local copy instead of downloading
# 27 x 27 signed bytes: row = previous letter (a..z, 26 = start of word), column = next letter
# (26 = end of word); each is round(4 * log2 P(next | previous)) with add-one smoothing over the
# 27 columns. Characters other than a..z are skipped.
import hashlib, math, sys, urllib.request
from pathlib import Path

COMMIT = "20f5cc9b3f0ccc8ce45d814c532b7c2031bba31c"
URL = f"https://raw.githubusercontent.com/dwyl/english-words/{COMMIT}/words_alpha.txt"
SHA256 = "3ed0c94610d8bcf7c11bbb49c56aa49c7234d32b66824df91f554169e572da48"
OUT = Path(__file__).resolve().parent.parent / "crates/netronym-server/data/bigrams.bin"

def table(words: bytes) -> bytes:
    counts = [[0] * 27 for _ in range(27)]
    for word in words.decode("ascii").split():
        prev = 26
        for ch in word.lower():
            if "a" <= ch <= "z":
                nxt = ord(ch) - ord("a")
                counts[prev][nxt] += 1
                prev = nxt
        counts[prev][26] += 1
    out = bytearray()
    for row in counts:
        total = sum(row) + 27
        for c in row:
            out.append(round(4 * math.log2((c + 1) / total)) & 0xFF)
    return bytes(out)

def main(args: list[str]) -> int:
    if "--words" in args:
        words = Path(args[args.index("--words") + 1]).read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:
            words = r.read()
    if hashlib.sha256(words).hexdigest() != SHA256:
        print(f"words_alpha.txt: SHA-256 is not {SHA256}", file=sys.stderr)
        return 1
    data = table(words)
    if "--check" in args:
        if OUT.read_bytes() != data:
            print(f"{OUT}: differs from what words_alpha.txt gives", file=sys.stderr)
            return 1
        print(f"{OUT}: up to date")
        return 0
    OUT.write_bytes(data)
    print(f"{OUT}: {len(data)} bytes")
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
