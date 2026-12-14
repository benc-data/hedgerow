# Security policy

Hedgerow is beta software that protects sensitive data, so security reports are very
welcome.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability. Use GitHub's private
vulnerability reporting instead: the **Security** tab of this repository, then **Report a
vulnerability**. Include a description, the affected version or commit, and steps to
reproduce. Never include real personal data.

We aim to acknowledge reports within a few days and to fix confirmed issues before
disclosing them.

## Scope

Especially interesting:

- any way to make the proxy forward a protected value to the database unencrypted, or
  return one to a caller whose policy should not see it;
- protected values, keys or blind-index keys appearing in logs, errors, alerts or metrics;
- crashes or hangs caused by malformed protocol messages;
- cryptographic misuse (nonces, associated data, key derivation).

Known gaps are listed in [docs/limitations.md](docs/limitations.md) and
[docs/threat-model.md](docs/threat-model.md).
