# Techclick security.txt Checker

Cloudflare Worker for `https://securitytxt.techclick.in/`.

The tool validates RFC 9116 `security.txt` files for public domains, analyzes pasted files, and generates starter output for Techclick learners and small product teams. It does not accept credentials, submit reports, or fetch arbitrary user-supplied paths.

## Checks

```bash
npm run check
npm run dry-run
```

## Safety

- Domain-only live checks.
- HTTPS `/.well-known/security.txt` and legacy `/security.txt` only.
- Blocks localhost, IP literals, and non-public domain shapes.
- Caps fetched response parsing to 40 KB.
- Does not follow user-provided policy/contact links for live enrichment.

