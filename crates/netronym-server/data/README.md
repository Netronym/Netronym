# Bundled data

## devices.toml

Device signatures for device type recognition (`src/identify.rs`), compiled into the program.

**Provenance.** Adapted from TelltaleDNS `presets/devices.toml` (MIT; see `NOTICE`), which wrote it
from vendors' public documentation (firewall allowlists, support pages) and its own observations.
No fingerprint database from another project (Fingerbank, nmap, Wireshark manuf) is used. There is
no upstream feed to download, so there is no update script (unlike `oui.tsv.gz`): the file is edited
by hand.

**Fields** of each `[[device]]`:

| Field | Meaning |
| --- | --- |
| `id` | Stable identifier, `[a-z0-9][a-z0-9-]*`, unique in the file. Shown by the API as `product_id`. |
| `name` | What the UI shows ("Roku player"). |
| `class` | `phone tablet laptop desktop tv streaming speaker console camera doorbell plug bulb thermostat hub vacuum printer nas network appliance wearable car other` (default `other`; `unknown` is not allowed). |
| `vendors` | Words matched, as whole words and in any case, against the MAC vendor. |
| `vendor_required` | The vendor must match, or the signature scores 0. |
| `hostname_patterns` | Globs (`*`, `?`) matched against the names the device announces. |
| `domains` | `{ name, weight }`: at most 16, at least two labels each; a query for a subdomain counts. Weights are relative to each other. |
| `enabled` | `false` (in a local file) removes a shipped signature of the same `id`. |

A signature needs at least one of `vendors`, `hostname_patterns` or `domains`.

**Editing.** Edit by hand; keep 3–8 domains per signature; give the most telling domain the highest
weight. Score = 0.60 × matched domain weight / total + 0.25 × vendor + 0.15 × name; a known vendor that
does not match halves it; likely from 0.60, possibly from 0.35. Run
`scripts/cargo.sh test -p netronym-server identify` to check the file. To try a change without
rebuilding, put the signatures in a file and set `[runtime_clients] identify_signatures`.

## bigrams.bin

The letter-pair table of the random-looking-name score (`src/anomalies/dga.rs`), compiled into
the program: 27 x 27 signed bytes, row = previous letter (`a`-`z`, 26 = start of the word),
column = next letter (26 = end), each `round(4 * log2 P(next | previous))` with add-one smoothing.

**Provenance.** Computed by `scripts/bigrams.py` from `words_alpha.txt` of
[dwyl/english-words](https://github.com/dwyl/english-words) at commit
`20f5cc9b3f0ccc8ce45d814c532b7c2031bba31c` (SHA-256 `3ed0c94610d8bcf7c11bbb49c56aa49c7234d32b66824df91f554169e572da48`).
That list is in the public domain (the Unlicense); the table is dedicated to the public domain
likewise (`LICENSES/Unlicense.txt`). The file is byte-identical to the table TelltaleDNS ships.

**Rebuilding.** `scripts/bigrams.py` downloads the list, checks its SHA-256 and writes the file;
`scripts/bigrams.py --check` only compares; `--words FILE` uses a local copy. It needs the network
and is not run in CI.
