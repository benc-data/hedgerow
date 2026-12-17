# Copies for hedgerowdb.com

The marketing site is **not** in this repository. It lives in the private repo
[`benc-data/hedgerowdb.com`](https://github.com/benc-data/hedgerowdb.com)
(description: "Website and analytics Worker for hedgerowdb.com"), served through
Cloudflare at [hedgerowdb.com](https://hedgerowdb.com). A clone of that repo from
this environment returned "repository not found", so these files are verified
copies of what should be published, not a checkout of the site source.

Publish:

| File in this folder | Serve at |
| --- | --- |
| `llms.txt` | https://hedgerowdb.com/llms.txt |
| `llms-full.txt` | https://hedgerowdb.com/llms-full.txt (`text/plain; charset=utf-8`) |

`llms.txt` is the live file plus two optional links: `llms-full.txt` and the
[dev.to article](https://dev.to/benc-data/what-a-field-encryption-proxy-can-and-cant-hide-from-your-database-15ac).
Every claim in `llms-full.txt` was checked against this repo’s README and
`docs/` (limitations, comparison, benchmarks, threat model) at the same
revision as this change.

Also apply in the site source (HTML is not duplicated here):

1. Use **beta** everywhere, not "early preview" (home fineprint, FAQ "Is it
   ready for production?", and the matching JSON-LD).
2. Describe canaries as alerting when read **through the proxy** (or "through
   Hedgerow"). A direct database read cannot trigger them.
3. Link the same dev.to article from the footer, next to GitHub.

Do not describe the 2026-12-14 review as an external or independent audit.
`docs/security-review.md` already calls it an automated second review.
