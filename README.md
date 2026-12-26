# metaprob

Read-only deep metadata and container forensics for images, video and audio.
Pure Python standard library — no network, no cloud, no AI in the output path.
The same file always produces the same report.

**v1.0.10**

## Read this first

A personal triage and learning tool, not a certified forensic product. No
chain-of-custody controls, no signature verification, not validated against any
forensic standard. Verify independently, and consult a professional for anything
with legal stakes.

## What it does

- SHA-256 / SHA-1 / MD5 over the whole file
- Byte-level parsers:
  - **JPEG** — EXIF IFD0 / Exif / GPS / Interop / IFD1, XMP, IPTC-IIM, JFIF, SOF
  - **PNG** — chunks with CRC verification, eXIf, tEXt / zTXt / iTXt, with a
    decompression cap on text chunks
  - **MP4 / MOV / 3GP** — full box tree with byte offsets, `ilst`, QuickTime
    `udta` items, `mdta` keys, XMP in a `uuid` box, `tkhd` rotation
  - **Matroska / WebM** — EBML tree, DateUTC, tracks, tags
- Cross-checks ffprobe, exiftool and mediainfo when installed. The Tools line
  lists only the ones that actually ran
- Rule-based findings: GPS with a map link, device serial, zeroed timestamps,
  future dates, creation after modification, container-vs-EXIF disagreement,
  software fingerprints, stripping indicators, PNG CRC and trailing data
- Timeline of every timestamp, in UTC and IST, with EXIF offset-time support
- Markdown + HTML reports, batch mode with an index, compare mode, and
  hash-only / structure-only / tag-only views
- Never writes to the source file

## Known gaps

- **HEIC / AVIF** — sniffed as ISO-BMFF, so you get a partial box tree but no
  EXIF. Not supported.
- No C2PA / Content Credentials detection.
- Nothing inside ZIP, EPUB or PDF containers.
- No write, edit or strip capability.
- `mediainfo` output is collected but not displayed.

## Tested

- MKV with large video files
- JPEG with camera EXIF, 2019–2026, several devices
- Batch over 481 real files (467 JPG, 14 MP4) from a live camera roll: zero
  crashes, zero skipped
- 14 real MP4s: the box tree agrees with ffprobe on dimensions, audio and codec,
  and container timestamps match to the second
- Android shared storage (`/storage/emulated/0`), where `mmap` is refused
- Truncated and corrupt JPEG / PNG / MKV: reported, never crashed

## Not tested

- iPhone / iOS originals
- MKV / WebM against real-world files (only generated ones so far)
- Any platform other than Termux on Android

## Install

```bash
pkg install python
pkg install exiftool ffmpeg mediainfo   # optional, strongly recommended
```

## Use

```bash
python3 metaprob.py                    # interactive menu
python3 metaprob.py clip.mp4           # analyse, print to terminal
python3 metaprob.py clip.mp4 -o out/   # also write Markdown + HTML
python3 metaprob.py clip.mp4 --mode tags
python3 metaprob.py --version
```

Reports default to a `meta-reports/` folder next to where you run it.

## Version history

- **v1.0.10** — batch mode: an empty answer at the folder prompt no longer resolves to the current directory and scans it
- **v1.0.9** — Matroska tree no longer fills with cluster and cue-point nodes; large MKVs no longer hit the 4000-node cap and stop parsing early
- **v1.0.8** — JPEG end-of-image marker is now checked (missing `FF D9` → truncation, bytes after it → appended payload); compare mode indexes duplicate tag names instead of overwriting them; tracks written at different times are reported
- **v1.0.7** — XMP inside an MP4 `uuid` box is now decoded; an unreadable file
  or unwritable report folder reports a clean error instead of a traceback;
  rotation is reported as −180…180 to match ffprobe
- **v1.0.6** — decompression cap on PNG text chunks (a 20 KB file could
  previously allocate 40 MB); bounds checks on every box read; `tkhd` rotation;
  EXIF offset-time support; box-header heuristic
- **v1.0.5** — reports stay plain text: control bytes in MP4 item types are
  escaped instead of written raw, which had made the `.md` files binary to grep
  and diff
- **v1.0.4** — MKV DateUTC was 100× too large; compare-mode noise filter was
  non-functional; short-key fingerprints matched inside other words; "EXIF
  present but unreadable" split from "EXIF absent"; QuickTime `udta/©nam`
  items extracted
- **v1.0.3** — timeline includes container timestamps; `mdta` key names
  resolved; float32 values decoded
- **v1.0.2** — buffered-read fallback where `mmap` is unavailable, which had
  silently disabled every parser on Android shared storage
- **v1.0.1** — no self-matching software fingerprint; Tools line reports only
  tools actually used; per-parser crash isolation
- **v1.0.0** — first release

## License

MIT — see [LICENSE](LICENSE).
