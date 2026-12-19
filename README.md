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

## Roadmap

- macOS: quarantine xattr, codesign/notarization, bundle contents
- Archives: zip bomb, zip slip, symlinks, executables inside
- Trailing data after end of file, entropy blocks
- `quarantine` / `restore` / `run` (sandboxed) subcommands
- `watch ~/Downloads`
