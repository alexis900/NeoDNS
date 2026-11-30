# Security policy

## Reporting

Do not open a public issue for a vulnerability that can be exploited. Report it
privately to the maintainers through GitHub Security Advisories on
`alexis900/NeoDNS`.

Include the affected version, a minimal reproduction, the impact and any
suggested mitigation. Do not include real tokens, secrets or personal data.

## Scope

In scope:

- Authentication bypass, session fixation or CSRF.
- Cross-organization access to zones, records or audit events.
- Permission escalation through API or console.
- Injection, SSRF, path traversal or unsafe deserialization.
- Secret or token leakage in logs, responses or the repository.
- Weak cryptography or key handling.

Out of scope for 0.1:

- The absence of a DNS engine: the release does not serve DNS.
- Missing rate limiting, audit hash chain or session revalidation on every
  request; they are documented limitations with a roadmap item.
- Vulnerabilities in NeoID itself; report them to the NeoID project.

## Handling

The maintainers will acknowledge the report, reproduce it, prepare a fix and
coordinate disclosure. Security fixes use the `security` commit type and a
private advisory until a release is available.
