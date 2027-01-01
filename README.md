# dinkster-token-verifier

This Python library lets services verify [Dinkster](https://github.com/Kosinkadink/Dinkster)
access tokens and signed policy snapshots. Application users do not need to
install it separately. The verifier fetches and caches public signing keys;
it does not issue tokens, store accounts or run a service.

## Install and check locally

Use Python 3.12 or newer. In your service's virtual environment, install the
stable package and record its exact version and wheel hashes in your lockfile:

```sh
python -m pip install dinkster-token-verifier==0.1.2
```

[Stable 0.1.2](https://pypi.org/project/dinkster-token-verifier/0.1.2/) rejects
tokens with the `api:mint` scope. If your service verifies mint-only tokens,
the [0.1.3.dev7 development wheel](https://pypi.org/project/dinkster-token-verifier/0.1.3.dev7/)
supports them. Pin `dinkster-token-verifier==0.1.3.dev7` explicitly for that version.

To work on the verifier instead, start in the repository root. These POSIX
shell commands run the [verifier tests](https://github.com/Kosinkadink/dinkster-token-verifier/blob/main/tests/test_verifier.py) with local
test keys and simulated HTTP responses. No account or live token is needed.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
python -m pytest -q tests/test_verifier.py
```

## Verify a request

Configure the issuer, audience and public key URL from trusted service settings.
Replace the example values before integration. Reuse one verifier across
requests so its key cache survives. Pass the token without the `Bearer ` prefix.

```python
from dinkster_token_verifier import TokenVerifier

verifier = TokenVerifier(
    jwks_url="https://identity.example/.well-known/jwks.json",
    issuer="https://identity.example",
    audience="dinkster-session",
)


async def request_principal(access_token: str):
    return await verifier.verify(access_token)
```

Reject the request if the result is `None`. Otherwise check the returned
principal's grants for the requested operation and resource. A valid signature
alone does not authorize the operation.

## Access token contract

`TokenVerifier` accepts a compact JWS with three base64url segments and an
Ed25519 protected header. `typ` may be omitted; when present it must be `JWT`:

```json
{"alg":"Ed25519","kid":"<key id>","typ":"JWT"}
```

The signed payload must contain these claims:

- `iss` and `aud`: exactly the configured issuer and audience.
- `sub`: `u_<uuid>` for a human or `k_<uuid>` for an API-key agent.
- `kind`: `human` or `agent`, consistent with `sub`.
- `org`: a canonical organization UUID or `null`.
- `acct`: the canonical account UUID.
- `key`: the canonical API key UUID for an agent, otherwise `null`.
- `key_scopes`: a nonempty, unique subset of the supported API key scopes for
  an agent, otherwise `null`.
- `grants`: a map from `org:<uuid>` or `project:<uuid>` to capability strings.
- `iat` and `exp`: integer Unix timestamps no more than 10 minutes apart.
- `jti`: a canonical UUID.

In `0.1.3.dev7`, a mint-only agent token must have `api:mint` as its sole scope,
`org` set to `null` and exactly one project grant with an empty capability list.

The verifier allows 30 seconds of clock skew and returns `None` for an invalid,
expired, malformed, unsupported, or unverifiable token. It returns an immutable
`VerifiedPrincipal` after all signature, claim, scope, and context checks pass.

## JWKS discovery and rotation contract

The caller supplies the HTTPS JWKS URL advertised by its trusted identity
service. Dinkster identity publishes it at `/.well-known/jwks.json`. The
response must be a JSON object whose `keys` array contains one or more public
OKP Ed25519 signing keys. Every key must have a unique nonempty `kid`,
`kty: "OKP"`, `crv: "Ed25519"`, `alg: "Ed25519"`, optional `use: "sig"`, and
no private `d` value.

Keys are cached for at most 300 seconds by default. A smaller HTTP
`Cache-Control: max-age=<seconds>` shortens that lifetime. An unknown `kid`
causes one refresh so newly rotated keys become usable before the cache
expires; repeated unknown key IDs are throttled for 5 seconds. A failed
refresh retains a previously cached matching key and backs off another fetch
for 5 seconds. Identity services must therefore publish retired public keys
until every access token signed by them has expired.

## Signed policy snapshots

`dinkster_token_verifier.policy_snapshots` verifies Ed25519 JWT policy
snapshots against caller-supplied trusted JWKS. Snapshots use type
`dinkster-policy+jwt`, format 1, an exact 10-minute lifetime, and signed inputs
whose recomposition must equal the signed effective policy. The pure policy
models and narrowing-only evaluator live in `dinkster_token_verifier.policy`.

## Releases

Stable releases use the matching `vX.Y.Z` tag and build a wheel and sdist.
Main pushes publish a wheel-only development release using the next patch
and the total reachable commit count, such as `0.1.3.dev42`. Other branches
and pull requests build development wheels without publishing. See the
[release workflow](https://github.com/Kosinkadink/dinkster-token-verifier/blob/main/.github/workflows/release.yml)
for the exact checks.

Release wheels record the source commit in package metadata and
`dinkster_token_verifier/_release.json`. Main publication records the same
version and commit in an immutable annotated `main-VERSION` tag. Stable tags
are annotated by the authorized publisher at the validated landed commit.
Consumers update their exact requirement and lock together after publication.

The workflow uses PyPI trusted publishing from the `pypi` environment of
`Kosinkadink/dinkster-token-verifier`. It does not store a PyPI API token.

## Acknowledgements

[joserfc](https://github.com/authlib/joserfc) verifies signatures,
[HTTPX](https://github.com/encode/httpx) fetches public keys and
[Pydantic](https://github.com/pydantic/pydantic) validates policy models.

## License

[Apache License 2.0](https://github.com/Kosinkadink/dinkster-token-verifier/blob/main/LICENSE)
