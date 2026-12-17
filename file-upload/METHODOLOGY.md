# File Upload Testing Methodology

Mapped to OWASP WSTG-BUSL-09 (Upload of Malicious Files) and WSTG-BUSL-08 (Unexpected File Types), extended with checks WSTG does not cover separately (XXE in office/SVG, polyglots, stored XSS, CSV injection, storage and access control, race conditions).

## WSTG coverage map

| WSTG-BUSL-09 item | Where in this repo |
|---|---|
| Define what "malicious" means for the app | Step 1 below |
| EICAR known-malicious file, confirm rejection | `generate_test_files.py` → `out/av/` (EICAR as .com/.txt/.exe/.jpg/.pdf/.docx, zipped, nested zip, HTML-embedded) |
| Multi-file upload: each file checked individually | Step 4 below |
| Exploit payload (Metasploit exe) | Harmless substitute: `av/eicar.exe`, `av/fake_exe.jpg` (PE header). Use msfvenom only if explicitly in scope and agreed with client |
| Malicious file test | `out/av/`, `out/xss/`, `out/xxe/` |
| Web shell / backdoor | `out/rce/` + `intruder/content-payloads.txt` (marker `UPLOAD_49`, no command exec) |
| Invalid file with acceptable extension | `out/invalid/` (empty, text-as-jpg, HTML-as-png, truncated, wrong magic, corrupt zip/docx) |
| Source code review functions | `intruder/source-review-grep.txt` |
| Content-Type spoofing | `intruder/content-types.txt` |
| Alternate executable extensions (.php5 .shtml .asa .cer .jsp .jspx .aspx .asp .phtml) | `extensions.txt`, `intruder/filenames.txt` |
| Case changes (.PhP, .AspX) | `intruder/case-variants.txt` (all permutations) |
| Trailing dots/spaces, `;`, null byte (`.asp%00.jpg`, `1.jpg%00.php`) | `intruder/server-parsing-tricks.txt`, `intruder/filenames.txt` |
| IIS 6 `file.asp;file.jpg` | `intruder/server-parsing-tricks.txt` |
| Nginx `test.jpg/x.php` | `intruder/server-parsing-tricks.txt` (access-path section) |
| Zip path traversal | `out/archive/zipslip.zip`, `tarslip.tar`, `symlink.zip` |
| Zip bomb | `out/archive/zipbomb_*.zip`, `many_entries.zip` (QA only) |
| Files not stored where users can access them directly | Step 7 below |

## Step-by-step

### 1. Recon
- Find every upload point: profile picture, attachments, import (CSV/XLSX/XML), document upload, upload-from-URL, API endpoints, mobile endpoints, chunked/resumable uploads.
- Note allowed types from UI/docs/JS validation, size limit, where files are stored (same domain, CDN, S3), how they are served back, and any processing (resize, thumbnail, PDF render, AV scan, extraction).
- Decide what "malicious" means for this app (executes on server, renders in browser, parsed by backend, opened by staff).

### 2. Baseline
- Upload a valid file, capture request/response in Burp, record the returned path/ID and the GET request that retrieves it.
- Check response headers on retrieval: `Content-Type`, `Content-Disposition`, `X-Content-Type-Options: nosniff`, CSP.

### 3. Validation bypass (Intruder)
Run in this order; stop expanding once you know what is accepted.
1. `extensions-clean.txt` / `filenames.txt` – what extensions pass.
2. `case-variants.txt` – case-insensitive checks.
3. `content-types.txt` – is MIME trusted.
4. `magic-bytes.txt` – is signature checked.
5. `double-extensions.txt` – first/last/contains extension logic.
6. `server-parsing-tricks.txt` – IIS/Apache/Nginx/Tomcat parsing.
7. `filename-injection.txt` – traversal and injection in filename.

Client-side validation only? Bypass by editing the request in Burp after selecting a valid file.

### 4. Malicious content
- `out/rce/` with any accepted executable extension → open URL → look for `UPLOAD_49`.
- `out/polyglot/` → valid images with marker; checks `getimagesize`/magic-byte-only validation and whether images are re-encoded (marker should disappear if re-encoded).
- `.htaccess`, `.user.ini`, `web.config` → then upload `test.jpg` with marker and request it.
- `out/av/` → EICAR in each format; confirm rejection or quarantine.
- **Multi-file upload:** send one clean file + one EICAR/marker file in the same request (and EICAR as 2nd/3rd/last part). Every file must be checked, not just the first.

### 5. Client-side impact
- `out/xss/` → SVG/HTML/XHTML/XML/PDF; stored XSS if served inline from the app origin.
- `out/xss/test.csv` → formula injection when exported/opened by admins.
- Filename XSS from `filename-injection.txt` → check where the name is displayed (lists, admin panel, emails).

### 6. Parser attacks
- `out/xxe/` → SVG/XML/DOCX/XLSX with OOB entity; watch Collaborator.
- SVG `<image>` and HTML-to-PDF → SSRF via renderer.
- Upload-from-URL → SSRF (Collaborator, internal IPs, cloud metadata) within scope.
- `out/archive/` → zip slip (look for `ZIPSLIP_MARKER` outside target dir, or extracted `zipslip.php`), symlink (does extraction follow link and reveal `/etc/hostname`?).

### 7. Storage and access
- Is the file stored under web root and directly reachable? (WSTG: should not be.)
- Predictable names/IDs → IDOR; access as unauthenticated user and as another user.
- Original filename kept, or renamed to a random ID?
- Served from separate sandbox domain? `Content-Disposition: attachment`? `nosniff`?
- Nginx/IIS path tricks on retrieval URL (`server-parsing-tricks.txt` access section).
- Overwrite: upload same name twice / name of an existing app file.

### 8. Business logic and DoS (QA / approved only)
- Size limit enforced server-side? Send larger than limit, and lie in `Content-Length`.
- Upload quota / count limits, rate limiting on upload endpoint.
- `out/archive/zipbomb_*.zip`, `many_entries.zip`, `out/dos/pixel_flood.*`.
- Race condition: request uploaded file in a loop while uploading, before AV/validation deletes it (Turbo Intruder).

### 9. Source review (if available)
- `grep -rnE -f <(grep -v '^#' intruder/source-review-grep.txt) src/`
- Verify allowlist, server-side rename, content validation/re-encoding, archive path canonicalisation, storage outside web root, AV before availability.

## Generating the files

```
python3 generate_test_files.py --collab YOUR.oastify.com --bomb-mb 100
```

Output goes to `./out/` (git-ignored).

## Reporting severity guide

| Result | Typical severity |
|---|---|
| `UPLOAD_49` executes | Critical (RCE) |
| Zip slip writes outside dir / overwrites app file | High–Critical |
| XXE with Collaborator hit | High |
| Stored XSS via SVG/HTML on app origin | Medium–High |
| EICAR accepted where AV scanning is a stated control | Medium |
| IDOR / unauthenticated access to uploads | Medium–High (depends on data) |
| Zip bomb / pixel flood causes outage | Medium |
| Executable extension accepted but never executed or served inline | Low |
| CSV formula injection | Low–Medium |
| Missing `nosniff` / `Content-Disposition` alone | Informational–Low |

## Remediation (for report)
- Allowlist extensions after normalising (case, trailing dots/spaces, null bytes, `;`, `::$DATA`).
- Validate content (magic bytes + full parse); re-encode images; strip metadata.
- Rename files server-side (random ID); never use user path components.
- Store outside web root or on a separate domain/bucket; serve with `Content-Disposition: attachment`, correct `Content-Type`, `nosniff`.
- AV-scan every file before it is available, including each file in multi-uploads and contents of archives.
- Canonicalise archive entry paths; reject `..`, absolute paths and symlinks; limit total uncompressed size, ratio and entry count.
- Disable external entities in XML/Office/SVG parsers.
- Enforce size limits and rate limits server-side; require authentication and authorisation on retrieval.
