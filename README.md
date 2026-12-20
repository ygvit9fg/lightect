# lightect

Light static triage for downloaded files (macOS-first, written in Rust).

lightect never runs or opens the files it scans. It only looks at structure
and says "this looks odd". No findings does **not** mean a file is safe.

## Usage

```
lightect scan <files...> [--json]
```

Exit codes: `0` nothing notable, `1` at least one MEDIUM/HIGH finding, `2` scan error.

## Detectors

| Detector | What it flags |
|---|---|
| `magic-vs-extension` | Extension does not match real file type (e.g. Mach-O named `.pdf`) |
| `trailing-data` | Data after the logical end of PNG / JPEG / GIF / PDF / ZIP, unusual PNG chunks, missing end marker. Prints an extract command (`tail -c +N`) |
| `archive` | ZIP: zip slip (`../`, absolute paths), symlinks pointing outside, overlapping entries and huge declared sizes (zip bombs), duplicate names, spoofed names, Office macros, `.app`/`.command`/`.pkg`/LaunchAgents inside, encrypted entries. gzip: absurd compression ratio |
| `random-looking-text` | `.txt` / `.csv` / `.json` / source files whose contents look encrypted or packed (high entropy) |

Notes:
- Known vendor PNG chunks (Apple `iDOT`, C2PA `caBX`, ImageMagick `vpAg`) are not flagged;
  other non-standard chunks are reported as LOW.
- Phone photos often legitimately carry a second JPEG or an MP4 after the first image
  (MPF, motion photos); these are reported as LOW.
- Archives are never decompressed: only the ZIP table of contents / gzip footer is read.
  Limitation: sizes in an archive header can lie, so a bomb that under-reports its size is not caught.
- Big files are never loaded: chunk headers are walked with seeks, PDFs/ZIPs are searched
  from the end. A 2 GB file scans in milliseconds with ~10 MB of memory.

## Roadmap

- macOS: quarantine xattr, codesign/notarization, bundle contents
- Archives: tar / 7z / rar listing, nested archive inspection
- More formats for trailing data (MP4, WAV, ELF/Mach-O overlays)
- `quarantine` / `restore` / `run` (sandboxed) subcommands
- `watch ~/Downloads`
