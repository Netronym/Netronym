# devices.toml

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
