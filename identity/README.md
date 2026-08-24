# Proxy Identity Material

This directory holds the cryptographic identity material used by the proxy to
derive its **identity fingerprint** — a short, verifiable identifier that
clients can use to confirm who operates the proxy before paying for access.

## Files

### `public-key.asc`

The proxy operator's OpenPGP **public** key (ASCII-armored). This is imported
into the Worker as a text module (see the `rules` entry in `wrangler.jsonc`)
and parsed at runtime by [`src/identity.ts`](../src/identity.ts) to compute
the fingerprint.

This file is safe to share — it is a *public* key. It is served verbatim by
the `GET /__x402/identity?format=pgp` endpoint, so it can be fetched directly
with tools like `gpg --fetch-keys`.

For this key:

| Field            | Value                                              |
| ---------------- | -------------------------------------------------- |
| Fingerprint      | `BFB7 CF81 752D 9F61 6F18 578C CD71 403B 1D04 F81D` |
| Long key ID      | `CD71403B1D04F81D`                                 |
| Algorithm        | RSA Sign-Only (v4)                                 |
| User ID          | `hercheldavis.com@icloud.com`                      |

### `Fast_Vault_1_D8A8-8CC8-ca69-share1of2.vult`

A **Vultisig** vault share (one share of a Shamir-split 1-of-2 vault) tied to
the operator's identity. This is **private key material** and is kept on disk
only — it is **never** loaded by the Worker or exposed through any endpoint.

> ⚠️ **Do not expose this file.** A single vault share does not reveal the
> full secret on its own, but it must never be served over HTTP or bundled
> into the Worker. Treat it with the same care as any other credential.

## How the fingerprint is derived

For a v4 OpenPGP key, the fingerprint is:

```
SHA-1(0x99 || 2-byte big-endian length || public-key packet body)
```

per [RFC 4880 §12.2](https://www.rfc-editor.org/rfc/rfc4880#section-12.2).
The Worker computes this at runtime with Web Crypto (`crypto.subtle.digest`)
and caches the result for the lifetime of the isolate.

## Overriding the key

To rotate the identity key without changing source, set the
`IDENTITY_PUBLIC_KEY` environment variable (in `wrangler.jsonc` `vars`, or as
a secret) to an armored public key block. When set, the fingerprint is derived
from that key instead of `public-key.asc`.

## Endpoints

| Endpoint              | Description                                                |
| --------------------- | ---------------------------------------------------------- |
| `GET /__x402/identity` | Full identity as JSON (fingerprint, key ID, algorithm, …) |
| `GET /__x402/identity?format=pgp` | Armored public key (`application/pgp-keys`)    |
| `GET /__x402/health`  | Includes `identityFingerprint` and `identityKeyId`         |
| `GET /__x402/config`  | Includes an `identity` summary                             |

The operator identity also backs the **verified commit log** (`push`/`pull`/
`commit`): the Worker verifies OpenPGP-signed commits against this public key.
See [`../COMMITS.md`](../COMMITS.md) for details.
