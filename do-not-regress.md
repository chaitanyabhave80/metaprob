# do-not-regress.md

Rules for metaprob.py. Read before editing. Each line is a bug that was
fixed; breaking any of these re-opens it.

## Docstring / metadata

- Docstring must say `Requires: Python 3.10+`, never 3.9+.
- Docstring must not claim the tool "re-verifies the hash at the end" —
  the code hashes once and prints the verification command.
- README header version must equal `VERSION` in the file.
- README version history must include the entries for: JPEG EOI check,
  compare() per-key indexing, track-timestamp finding — in the block for the
  current VERSION in metaprob.py.

## Parser invariants

- EBML DateUTC: divide nanoseconds by 1000, not 10.
- Matroska: only the first `MAX_CLUSTER_NODES` clusters get a tree node, and
  Cues is summarised as one node with `cue.count` — never one node per
  CuePoint. Otherwise large MKVs hit `MAX_TREE_NODES` and are falsely
  reported as "Container could not be parsed completely".
- JPEG: scan for EOI (FF D9). No EOI → "JPEG has no EOI marker".
  Bytes after EOI → "Data after JPEG end marker".
- JPEG header: `body_end > n` sets `truncated = True`; handle 0xFF fill
  bytes; 0x01 (TEM) is a standalone marker.
- PNG: `body_end + 4 > n` sets `truncated = True`; trailing check is
  `trailing > 0`, message distinguishes "after IEND" vs "no IEND".
- MP4 `mp4_walk`: on every early return (node cap, 64-bit header
  overflow, malformed box) set `a.truncated = True`.
- `mvhd`/`mdhd`/`tkhd`: bounds-check `blen < need` before reading;
  warn, never read zeros as a real timestamp.
- QuickTime `udta/©XXX`: extract with `mp4_quicktime_item`; "No user
  metadata" must count `udta.*` as user tags.
- XMP in MP4 `uuid` `be7acfcb97a942e89c71999491e3afac`: extract with
  `_extract_xmp`; "No user metadata" must consider XMP.
- JPEG `APP1.Exif` present but TIFF unreadable → "EXIF block present but
  unreadable", not "JPEG without EXIF".
- `safe_text` must escape control chars before any report write.
- PNG `zTXt`/`iTXt` decompress must cap at `MAX_DECOMP_BYTES`.

## Anomaly / comparison invariants

- Software fingerprints: keys < 4 chars use word-boundary match
  (`"obs"` must not match `"obsidian"`).
- `compare()` `flat()` must index duplicate `(group, name)` keys — no
  overwriting earlier tracks or earlier DQT/DHT entries.
- `compare()` VOLATILE must match actual tag names, not `"file.Accessed"`.
- No no-op `for t in a.tags: if t.name == "mdat.size": pass`.

## CI must verify

- `grep -n "3\.9" metaprob.py` returns nothing.
- Truncated MP4 → "Container could not be parsed completely", not
  "No user metadata".
- Appended JPEG → "Data after JPEG end marker".
- Truncated JPEG → "JPEG has no EOI marker".
- Many-cluster MKV → no "Container could not be parsed completely";
  cue.count and cluster.count present.
- Multi-track compare shows `tkhd.creation_time` differing.