# File Upload – Burp Intruder Payloads

Use only on authorised targets. Every payload here is a harmless proof of concept (`UPLOAD_49` marker, `alert(document.domain)`, out-of-band callback, EICAR test string).

## Files

| File | Intruder position | Purpose |
|---|---|---|
| `extensions-clean.txt` | extension only (`test§.php§`) | Extension blacklist / whitelist bypass |
| `filenames.txt` | whole filename (`filename="§test.php§"`) | Extensions + double extension, null byte, `;`, trailing space/dot, `::$DATA` |
| `double-extensions.txt` | whole filename | Every risky ext × 14 allowed exts, both orders: `test.jpg.php` (valid.invalid) and `test.php.jpg` (invalid.valid) |
| `case-variants.txt` | whole filename | Every upper/lower permutation of 25 risky extensions (`.PhP`, `.AsPx`, …) |
| `valid-invalid-short.txt` | whole filename | Short list, allowed ext first then risky ext: `test.pdf.exe`, `test.pdf:.exe`, `test.pdf;.exe`, … (4 allowed × 6 risky × 10 separators) |
| `separator-bypass-all.txt` | whole filename | All separator tricks in one list: `;.` `:.` `%3b` `%3a`, null byte, `#`, `?`, slashes, control and Unicode characters, NTFS streams, reversed order, stacked separators, duplicate `filename=`. Run once as-is, then again with *Payload processing → Decode → URL-decode* so `%00`, `%0a`, `%ef%bc%9b` etc. are sent as real bytes |
| `server-parsing-tricks.txt` | filename / GET path | IIS `file.asp;file.jpg`, IIS dir `test.asp/`, NTFS `::$DATA`, null byte, Apache multi-ext, Tomcat; plus Nginx/IIS `test.jpg/x.php` access paths (replace `UPLOAD_DIR`) |
| `source-review-grep.txt` | – | Upload-related function names for code review (PHP, Java, .NET, Node, Python, C) |
| `content-types.txt` | `Content-Type: §image/jpeg§` (part header) | MIME check bypass |
| `magic-bytes.txt` | start of file body | Signature check bypass |
| `content-payloads.txt` | file body | RCE marker, XSS, XXE/SSRF (OOB), CSV injection, .htaccess/.user.ini, SSI, EICAR |
| `filename-injection.txt` | whole filename | Path traversal, XSS / SQLi / command / template injection in filename, reserved names, long names, RTLO |

Replace `COLLABORATOR` with your Burp Collaborator / interactsh domain before running.

## Intruder setup

1. Send the upload request to Intruder.
2. Payload processing → **untick "URL-encode these characters"** (otherwise `%00`, `;`, `<` break).
3. For `magic-bytes.txt` lines written as `\x..`, add a payload processing rule → *Decode → (none)*, or paste raw bytes in Burp's hex editor; ASCII lines (`GIF89a;`, `%PDF-1.4`) work as-is.

### Attack combinations

| Attack | Positions | Lists | Goal |
|---|---|---|---|
| Sniper | filename | `filenames.txt` | Which extensions are accepted |
| Sniper | Content-Type | `content-types.txt` | Is MIME trusted |
| Pitchfork | filename + Content-Type | `filenames.txt` + `content-types.txt` (fixed `image/jpeg`) | Executable ext with image MIME |
| Cluster bomb | filename + body | accepted exts + `content-payloads.txt` | Find executable/renderable combos |
| Sniper | body prefix | `magic-bytes.txt` (body = `§§<?php echo 'UPLOAD_'.(7*7); ?>`) | Magic-byte bypass |
| Sniper | filename | `filename-injection.txt` | Traversal / injection in name |

Resource pool: 1–5 concurrent requests on prod-like environments.

## Detecting results

Grep – Match in Intruder results:

- Upload accepted: `success`, `uploaded`, `200`, returned file path/URL
- Rejected: `invalid`, `not allowed`, `extension`, `type`
- Errors worth reviewing: `exception`, `stack`, `SQL`, `syntax`, `path`

Then **open the uploaded file URL** (second Intruder run or Burp extension like *Upload Scanner*) and grep for:

- `UPLOAD_49` → server-side execution (RCE)
- `alert(document.domain)` rendered inline with `text/html` / `image/svg+xml` → stored XSS
- Collaborator hits → XXE / SSRF
- `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` present → good

Sort by status code and response length; outliers are interesting.

## Manual checks (not Intruder-friendly)

- `web.config` (IIS) multi-line handler override
- Real image with payload in EXIF: `exiftool -Comment='<?php echo "UPLOAD_".(7*7); ?>' img.jpg`
- DOCX/XLSX XXE: inject OOB entity into `word/document.xml` / `xl/workbook.xml`, rezip
- Zip slip (`../../` entries), symlink in archive, zip bomb (QA only)
- Pixel flood (64000×64000 image), oversized file vs. stated limit
- Access control: IDOR on file IDs, unauthenticated access, cross-user access
- Upload-from-URL → SSRF (Collaborator, `127.0.0.1`, `169.254.169.254`) within scope
- Race condition: request uploaded file before validation/AV deletes it
