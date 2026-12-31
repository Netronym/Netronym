# Data shipped with netronym-filter

- `catalog/lists.json`, `catalog/services.json`: the block list and blockable service catalogs
  (bundles: an index and every source document), built by `scripts/update-catalog.sh` from
  <https://github.com/Netronym/Catalog>: an index, a mirror of AdGuard's
  [HostlistsRegistry](https://github.com/AdguardTeam/HostlistsRegistry) (GPL-3.0) and Netronym's
  own entries. A bundle's `commit` field records the Catalog commit it was built from. See
  `src/catalog.rs`; `netronym-server` refreshes the catalogs at run time.
- `safesearch/*.txt`: safe search rules per search engine, from AdGuard Home
  `internal/filtering/safesearch/rules` at `ad5429a3` (GPL-3.0).
