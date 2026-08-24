# Operator Commit Log (push / pull / commit)

The proxy exposes a **verified, append-only commit log** built on the proxy
operator's OpenPGP identity (see [`identity/README.md`](./identity/README.md)
and [`src/identity.ts`](./src/identity.ts)).

The proxy publishes its operator identity (a public key + fingerprint). The
matching **private** key never lives on the Worker — it is kept in the
operator's Vultisig vault. This gives the right asymmetry for a payment proxy:

- The **Worker can verify** commits (it has the public key).
- The **Worker cannot forge** commits (it lacks the private key).

Only commits the operator signed offline are accepted.

## Endpoints

| Endpoint              | Verb | Auth                | Description                                           |
| --------------------- | ---- | ------------------- | ----------------------------------------------------- |
| `/__x402/commits`     | GET  | Public              | **Pull** the verified commit log (newest first).      |
| `/__x402/commits/:id` | GET  | Public              | **Pull** a single verified commit by id.              |
| `/__x402/commits`     | POST | Public (sig = auth) | **Push** a signed commit for verification + storage.  |
| `/__x402/health`      | GET  | Public              | Includes `commitCount` and `commitsUrl`.              |
| `/__x402/config`      | GET  | Public              | Includes a `commits` summary (count, latest id, ...). |

The pull endpoints are **always public**: a verified log is not secret, and
exposing it lets clients confirm — using the published identity fingerprint —
exactly which changes the operator attested to. Each served commit carries its
own signature, so clients can re-verify independently against
`GET /__x402/identity`.

The push endpoint is **public (no payment)**: authorization _is_ the signature.
Only the holder of the operator private key can produce a commit the Worker
accepts.

## What is a commit?

A commit is a small, deterministic, line-based record:

```
<message>
<author>
<timestamp>
<parent>   (empty for a root commit; otherwise the parent commit's id)
```

The **canonical commit bytes** (UTF-8, LF line endings) are exactly:

```
<parent>\n<author>\n<timestamp>\n<message>
```

> The message is the **last** field, so multi-line messages are unambiguous.
> See [`canonicalCommitBytes`](./src/commits.ts).

| Field       | Type           | Notes                                                       |
| ----------- | -------------- | ----------------------------------------------------------- |
| `message`   | string         | Human-readable change description (may be multiline).       |
| `author`    | string         | Identity of the committer, e.g. `Name <email@example.com>`. |
| `parent`    | string \| null | Id of the parent commit, or `""`/`null` for a root.         |
| `timestamp` | number         | Milliseconds since the Unix epoch.                          |

The commit **id** is `SHA-256(canonicalCommitBytes)` (hex). This makes pushing
the same signed commit **idempotent** — re-submitting a commit the Worker
already verified is a no-op (returns `200` instead of `201`).

## Pushing a commit

Sign the canonical commit bytes offline with the operator's OpenPGP private key
and POST the payload + the armored detached signature:

```bash
# 1. Build the canonical commit bytes (example).
printf '%s\n%s\n%s\n%s' \
  "" \
  "Operator <operator@example.com>" \
  "$(date +%s%3N)" \
  "rotate operator identity key to v2" \
  > commit.bin

# 2. Sign with the operator key (detached, binary signature).
gpg --armor --detach-sign --local-user operator@example.com \
  --output commit.sig commit.bin

# 3. POST to the proxy.
SIG="$(cat commit.sig)"
curl -X POST https://your-worker.dev/__x402/commits \
  -H "Content-Type: application/json" \
  -d "$(jq -n --arg sig "$SIG" \
        '{message:"rotate operator identity key to v2",
          author:"Operator <operator@example.com>",
          timestamp:1787148476000,
          parent:null,
          signature:$sig}')"
```

Reconstructing `commit.bin` must produce the **exact** canonical bytes above
(`<parent>\n<author>\n<timestamp>\n<message>`). If your `message` is multiline,
ensure it follows the third newline verbatim.

### Response

- `201 Created` — the commit was verified and stored; body is the
  [`StoredCommit`](./src/commits.ts).
- `200 OK` — the commit was verified and was already present (idempotent
  re-push).
- `401 Unauthorized` — the signature is invalid or was not produced by the
  operator's identity key.
- `400 Bad Request` — the body is malformed or missing required fields.
- `503` — the proxy identity is not configured or invalid (cannot verify).

The stored commit includes `identityFingerprint` and `identityKeyId` (the key
that verified it), plus `verifiedAt` (when the Worker verified it).

## Pulling the log

```bash
# Newest-first list (optionally capped with ?limit=N)
curl https://your-worker.dev/__x402/commits
curl 'https://your-worker.dev/__x402/commits?limit=10'

# A single commit
curl https://your-worker.dev/__x402/commits/<id>
```

Each entry is a `StoredCommit`:

```jsonc
{
	"id": "a1b2…(64 hex chars)",
	"message": "rotate operator identity key to v2",
	"author": "Operator <operator@example.com>",
	"parent": null,
	"timestamp": 1787148476000,
	"signature": "-----BEGIN PGP SIGNATURE-----\n...\n-----END PGP SIGNATURE-----",
	"identityFingerprint": "BFB7 CF81 752D 9F61 6F18 578C CD71 403B 1D04 F81D",
	"identityKeyId": "CD71403B1D04F81D",
	"verifiedAt": 1787148477000,
}
```

## How verification works

Signature verification is hand-rolled (no dependencies) using Web Crypto,
matching the style of `src/identity.ts`. It implements the v4 OpenPGP
construction per [RFC 4880](https://www.rfc-editor.org/rfc/rfc4880), sharing
the low-level packet-parsing primitives in [`src/openpgp.ts`](./src/openpgp.ts)
with the identity-fingerprint code:

1. Collect RSA key material from **every** Public Key (tag 6) **and** Public
   Subkey (tag 14) packet in the operator's published key block. A commit may
   be signed by the primary key **or** by a signing subkey (the bundled
   operator key carries one), so each candidate's modulus `n` and exponent `e`
   are imported as `RSASSA-PKCS1-v1_5` Web Crypto keys.
2. Parse the **signature** packet (tag 2): version, type, public-key algorithm,
   hash algorithm, hashed subpackets, the left-16 hash check, and the signature
   MPI.
3. Build the hash input: `canonicalCommitBytes || hashedPortion || trailer`,
   where `hashedPortion` is the signature packet's version..hashed-subpackets
   and the trailer is `0x04 0xFF` + a 4-byte big-endian length of that portion
   (RFC 4880 §5.2.4).
4. Sanity-check the left-16 bits of the digest, then try
   `crypto.subtle.verify("RSASSA-PKCS1-v1_5", ...)` against each candidate key
   until one verifies (binary 0x00 signatures use the bytes as-is; text 0x01
   signatures are canonicalized to CR+LF first).

Only RSA (algorithm 1 or 3) keys with SHA-1/SHA-256/SHA-384/SHA-512/SHA-224 are
verified — which covers the bundled operator key (RSA Sign-Only) and its
signing subkey. The operator identity reported on each commit is the
**primary** key's fingerprint/key ID (the published operator identity); the
subkey is simply a signing delegate.

## Storage & persistence

The log is an **in-memory, bounded ring buffer** (most recent N commits) held
per Worker isolate — the same approach used for the identity cache in
`src/identity.ts`. This keeps the feature working with **zero extra bindings**,
which suits a template.

For persistence across isolates and deploys, bind a KV namespace and replace
`pushCommit` / `listCommits` / `getCommit` in [`src/commits.ts`](./src/commits.ts)
with KV-backed implementations, e.g.:

```jsonc
// wrangler.jsonc
"kv_namespaces": [{ "binding": "OPERATOR_COMMITS", "id": "<your-kv-id>" }]
```

```ts
// env.ts
export interface Env extends CloudflareBindings {
	OPERATOR_COMMITS?: KVNamespace;
	// ...
}
```

## Testing

```bash
npm test            # unit tests for verification + the store
npm run test:client # end-to-end payment client (unchanged)
```

The unit tests sign a fixture commit with a real GnuPG key and assert that the
hand-rolled verifier accepts it and rejects tampering, cross-checked against the
trusted `openpgp.js` implementation.
