# Bundled YARA rules

Ruleset version: **2026.12.1** (must match `litmus.signatures.RULESET_VERSION`
and the `ruleset_version` line in `image_threats.yar`).

These rules are used only when YARA scanning is turned on. They need the
optional `yara-python` package (`pip install 'litmus-cli[yara]'`). litmus never
downloads rules or signatures.

## Scope

A small, curated set for image-borne threats, tuned for a low false-positive
rate. A match says the bytes match the pattern; it does not say the file is
malicious. No match does not say the file is safe.

| Rule | Matches |
| --- | --- |
| `litmus_php_in_image` | Image magic at offset 0 plus a PHP open tag and a command, eval or request-input call |
| `litmus_jsp_asp_in_image` | Image magic plus JSP/ASP web-shell markers |
| `litmus_imagetragick_mvg_msl` | ImageMagick MVG/MSL script with a command, file or URL payload (CVE-2016-3714 family) |
| `litmus_gifar_jar_polyglot` | Image magic plus a ZIP central directory with a JAR manifest or a `.class` entry |
| `litmus_html_script_polyglot` | Image magic plus HTML script, iframe, `onerror=` or `javascript:` |
| `litmus_svg_xxe` | Standalone SVG with an external XML entity (`SYSTEM`/`PUBLIC` to a URL scheme) |
| `litmus_svg_script_exfil` | Standalone SVG with a script that reads cookies, redirects, decodes or sends data |
| `litmus_pe_elf_in_image` | Image magic plus an embedded PE (valid `PE` header at `e_lfanew`) or ELF header |

"Image magic" means PNG, JPEG, GIF, WebP, BMP, TIFF, ICO, or an ISO-BMFF
`ftyp` with a HEIC/HEIF/AVIF brand. A "standalone SVG" starts with markup, has
`<svg` in the first 4 KiB, and has no HTML, template or script element before it.

## Changing the rules

Every rule needs `description`, `reference` (an `https://` URL), `severity` and
`author` meta, a positive fixture and at least two negatives in
`tests/test_yara_rules.py`. Bump the ruleset version in all three places.
