# Import OAuth issuers

`arkham registry from-oidc` and `from-openapi` turn a saved discovery or OpenAPI document into config: a `client_credentials` issuer becomes a fnox `[leases.<name>]` entry, an `authorization_code` issuer becomes an arkham `[rules.<name>]` with an `oauth2` block. They never fetch.

## Sub-features

- `registry-oidc` maps `token_endpoint` and `grant_types_supported` onto a lease in `fnox.toml`.
- `registry-openapi` imports every `type: oauth2` scheme by name (lease or rule) and reports `openIdConnect` schemes as skipped.
- `registry-no-overwrite` importing a name that already exists fails and names it.

## How to get to it (user POV)

- `arkham registry from-oidc <FILE> <SLUG> <ENV> --client-id <ID>` and `arkham registry from-openapi <FILE> <SLUG> <ENV> --client-id <ID>` (CLI reference), run inside a workspace.

## Driving it with mise tasks

- **Run.** `mise run verify:registry` (fixtures `integration/verify/fixtures/registry/`).
- **Pass when.** `PASS registry`.

## Gotchas

- The workspace needs a root marker (`.git`); the task creates one in its temp dir.
