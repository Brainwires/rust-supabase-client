# Security policy

## Supported versions

Security fixes are made for the latest 0.6.x release. Older versions are not
patched; please upgrade to the latest 0.6.x first.

| Version | Supported |
|---------|-----------|
| 0.6.x (latest) | Yes |
| < 0.6 | No |

## Reporting a vulnerability

Please report vulnerabilities privately, not in a public issue or pull request.

Use GitHub Security Advisories: open the
[Security tab](https://github.com/Brainwires/rust-supabase-client/security) of
the `Brainwires/rust-supabase-client` repository and choose
**Report a vulnerability**.

Include the affected crate and version, a description of the impact, and steps
or a minimal example to reproduce it.

## What to expect

This is a small project, so response times are best effort: we aim to
acknowledge a report within a few days and to keep you informed as we
investigate. Once a fix is released, we will publish an advisory and credit the
reporter if they wish.

## Scope

In scope: vulnerabilities in the crates of this workspace (`supabase-client-sdk`
and its `core`, `query`, `derive`, `auth`, `realtime`, `storage`, `functions`,
`graphql` and `wasm` crates), such as credential or token leakage, session
handling flaws, request forgery or injection through the query builders, and
unsafe handling of server input.

Out of scope: vulnerabilities in Supabase itself (report those to Supabase),
in third-party dependencies (report upstream; we will update once a fix is
available), and misconfiguration of your own project, such as exposing a
`service_role` key in client code.
