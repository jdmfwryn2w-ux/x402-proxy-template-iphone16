/**
 * Operator Commit Log — push / pull / commit
 *
 * Builds on the proxy's OpenPGP identity (see `src/identity.ts`) to provide a
 * verifiable, append-only log of operator "commits".
 *
 * - **commit** — a signed change record (message, author, parent, timestamp)
 *   with an OpenPGP detached signature produced offline by the operator using
 *   their private key (kept in the Vultisig vault, never on the Worker).
 * - **push** — `POST /__x402/commits` submits a signed commit. The Worker
 *   verifies the signature against the bundled operator *public* key and, only
 *   if it is valid, appends it to the log.
 * - **pull** — `GET /__x402/commits` (and `GET /__x402/commits/:id`) return the
 *   verified log so clients can confirm — using the published identity
 *   fingerprint — exactly which changes the operator attested to.
 *
 * Only the *public* key ever lives on the Worker, so the Worker can verify but
 * never forge commits. This is the right asymmetry for a payment proxy that
 * publishes its operator identity.
 *
 * Signature verification is hand-rolled (no dependencies) using Web Crypto,
 * matching the style of `src/identity.ts`. It implements the v4 OpenPGP
 * fingerprint/signature construction per RFC 4880.
 */

import { decodeArmor, parsePackets, type ProxyIdentity } from "./identity";

/** The unsigned content of a commit. Serialized deterministically for signing. */
export interface CommitPayload {
	/** Human-readable change description. */
	message: string;
	/** Identity of the committer, e.g. `Name <email@example.com>`. */
	author: string;
	/** ID of the parent commit, or `null`/`undefined` for a root commit. */
	parent?: string | null;
	/** Milliseconds since the Unix epoch. */
	timestamp: number;
}

/** A commit plus its detached OpenPGP signature (armored). Submitted via push. */
export interface SignedCommitInput extends CommitPayload {
	/** ASCII-armored detached OpenPGP signature over {@link canonicalCommitBytes}. */
	signature: string;
}

/** A verified, stored commit as served by the pull endpoints. */
export interface StoredCommit {
	/** SHA-256 of the canonical commit bytes (deterministic → idempotent push). */
	id: string;
	message: string;
	author: string;
	parent: string | null;
	timestamp: number;
	/** The verified armored signature, so clients can re-verify independently. */
	signature: string;
	/** Fingerprint of the operator key that verified this commit. */
	identityFingerprint: string;
	/** Key ID of the operator key that verified this commit. */
	identityKeyId: string;
	/** When the Worker verified and stored the commit (ms epoch). */
	verifiedAt: number;
}

/** OpenPGP packet tags (RFC 4880 §4.3) — the ones we parse here. */
const PACKET_TAG_PUBLIC_KEY = 6;
const PACKET_TAG_SIGNATURE = 2;

/** Public-key algorithm IDs (RFC 4880 §9.1) we can verify with RSA. */
const PK_ALGO_RSA_ENCRYPT_OR_SIGN = 1;
const PK_ALGO_RSA_SIGN_ONLY = 3;

/** Hash algorithm ID → Web Crypto hash name (RFC 4880 §9.4). */
const HASH_WEB: Record<number, string> = {
	2: "SHA-1",
	8: "SHA-256",
	9: "SHA-384",
	10: "SHA-512",
	11: "SHA-224",
};

interface ParsedSignature {
	sigType: number;
	pkAlgo: number;
	hashAlgo: number;
	/** version|sigType|pkAlgo|hashAlgo|2-byte hashedLen|hashedSubpackets */
	hashedPortion: Uint8Array;
	/** Left 16 bits of the signed hash (quick sanity check). */
	hashCheck: Uint8Array;
	/** Raw RSA signature value (MPI body, without the 2-byte length prefix). */
	signature: Uint8Array;
}

interface ParsedRsaPublicKey {
	version: number;
	algorithm: number;
	n: Uint8Array;
	e: Uint8Array;
}

/**
 * Deterministic serialization of a commit's payload for signing.
 *
 * Line-based, LF-terminated, with the free-form message last so multi-line
 * messages are unambiguous. The operator signs exactly these bytes (as a
 * binary OpenPGP detached signature, sig type 0x00) and submits the result.
 *
 * Format: `<parent>\n<author>\n<timestamp>\n<message>`
 */
export function canonicalCommitBytes(payload: CommitPayload): Uint8Array {
	const parent = payload.parent ?? "";
	return new TextEncoder().encode(
		`${parent}\n${payload.author}\n${payload.timestamp}\n${payload.message}`
	);
}

/** Read a big-endian unsigned MPI from `data` at `offset`. */
function readMPI(
	data: Uint8Array,
	offset: number
): { value: Uint8Array; next: number } {
	const bitLength = (data[offset] << 8) | data[offset + 1];
	const byteLength = Math.ceil(bitLength / 8);
	return {
		value: data.subarray(offset + 2, offset + 2 + byteLength),
		next: offset + 2 + byteLength,
	};
}

/** Strip leading zero octets so a big-endian integer is minimally encoded (JWK). */
function stripLeadingZeros(bytes: Uint8Array): Uint8Array {
	let i = 0;
	while (i < bytes.length - 1 && bytes[i] === 0) i++;
	return bytes.subarray(i);
}

/** Base64url-encode a byte array (for JWK RSA parameters). */
function bytesToBase64Url(bytes: Uint8Array): string {
	const binary = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
}

/** Convert a byte array to a lowercase hex string. */
function bytesToHex(bytes: Uint8Array): string {
	return Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

/**
 * Parse a v4 Public Key (tag 6) packet body and extract the RSA modulus `n`
 * and exponent `e`. Only v4 RSA keys (algorithm 1 or 3) are supported — which
 * covers the bundled operator key (RSA Sign-Only).
 */
function parseRsaPublicKey(body: Uint8Array): ParsedRsaPublicKey {
	const version = body[0];
	if (version !== 4) {
		throw new Error(
			`Unsupported OpenPGP key version: ${version} (only v4 is supported)`
		);
	}
	// 4 bytes creation time at offset 1, then 1 byte algorithm.
	const algorithm = body[5];
	if (
		algorithm !== PK_ALGO_RSA_ENCRYPT_OR_SIGN &&
		algorithm !== PK_ALGO_RSA_SIGN_ONLY
	) {
		throw new Error(
			`Unsupported public-key algorithm: ${algorithm} (only RSA is supported for commit verification)`
		);
	}
	let off = 6;
	const n = readMPI(body, off);
	off = n.next;
	const e = readMPI(body, off);
	return { version, algorithm, n: n.value, e: e.value };
}

/**
 * Parse a v4 Signature (tag 2) packet body.
 *
 * Body layout (RFC 4880 §5.2.3):
 *   1 octet  version (4)
 *   1 octet  signature type
 *   1 octet  public-key algorithm
 *   1 octet  hash algorithm
 *   2 octets hashed subpacket length
 *   ...      hashed subpackets
 *   2 octets unhashed subpacket length
 *   ...      unhashed subpackets
 *   2 octets left 16 bits of signed hash
 *   ...      signature MPI(s)
 */
function parseSignatureV4(body: Uint8Array): ParsedSignature {
	const version = body[0];
	if (version !== 4) {
		throw new Error(
			`Unsupported signature version: ${version} (only v4 is supported)`
		);
	}
	const sigType = body[1];
	const pkAlgo = body[2];
	const hashAlgo = body[3];
	const hashedLen = (body[4] << 8) | body[5];
	const hashedPortion = body.subarray(0, 6 + hashedLen); // incl. version..subpackets
	let off = 6 + hashedLen;
	const unhashedLen = (body[off] << 8) | body[off + 1];
	off += 2 + unhashedLen;
	const hashCheck = body.subarray(off, off + 2);
	off += 2;
	const sigMPI = readMPI(body, off);
	return {
		sigType,
		pkAlgo,
		hashAlgo,
		hashedPortion,
		hashCheck,
		signature: sigMPI.value,
	};
}

/** Import an RSA public key (n, e) into Web Crypto for PKCS#1 v1.5 verify. */
async function importRsaPublicKey(
	n: Uint8Array,
	e: Uint8Array,
	hashName: string
): Promise<CryptoKey> {
	return crypto.subtle.importKey(
		"jwk",
		{
			kty: "RSA",
			n: bytesToBase64Url(stripLeadingZeros(n)),
			e: bytesToBase64Url(stripLeadingZeros(e)),
			ext: true,
		},
		{ name: "RSASSA-PKCS1-v1_5", hash: { name: hashName } },
		false,
		["verify"]
	);
}

/**
 * Verify an OpenPGP v4 detached signature against an armored RSA public key.
 *
 * The hash input (RFC 4880 §5.2.4) is:
 *   signedData || hashedPortion || trailer
 * where `hashedPortion` is the signature packet's version..hashed-subpackets and
 * the trailer is `0x04 0xFF` followed by a 4-byte big-endian length of that
 * hashed portion. For text signatures (type 0x01) line endings are
 * canonicalized to CR+LF; binary signatures (0x00) use the bytes as-is.
 *
 * @returns `true` if the signature is cryptographically valid.
 */
export async function verifyDetachedSignature(
	data: Uint8Array,
	signatureArmored: string,
	publicKeyArmored: string
): Promise<boolean> {
	const pubPackets = parsePackets(decodeArmor(publicKeyArmored));
	const pubKeyPacket = pubPackets.find((p) => p.tag === PACKET_TAG_PUBLIC_KEY);
	if (!pubKeyPacket) {
		throw new Error("No Public Key packet (tag 6) in operator key");
	}
	const rsa = parseRsaPublicKey(pubKeyPacket.body);

	const sigPackets = parsePackets(decodeArmor(signatureArmored));
	const sigPacket = sigPackets.find((p) => p.tag === PACKET_TAG_SIGNATURE);
	if (!sigPacket) {
		throw new Error("No Signature packet (tag 2) in armored signature");
	}
	const sig = parseSignatureV4(sigPacket.body);

	if (
		sig.pkAlgo !== PK_ALGO_RSA_ENCRYPT_OR_SIGN &&
		sig.pkAlgo !== PK_ALGO_RSA_SIGN_ONLY
	) {
		throw new Error(
			`Unsupported signature public-key algorithm: ${sig.pkAlgo} (only RSA is supported)`
		);
	}
	const hashName = HASH_WEB[sig.hashAlgo];
	if (!hashName) {
		throw new Error(`Unsupported hash algorithm: ${sig.hashAlgo}`);
	}

	// Text signatures are over the document with EOLs normalized to <CR><LF>.
	let signedData = data;
	if (sig.sigType === 0x01) {
		signedData = new TextEncoder().encode(
			new TextDecoder().decode(data).replace(/\r?\n/g, "\r\n")
		);
	} else if (sig.sigType !== 0x00) {
		throw new Error(
			`Unsupported signature type: 0x${sig.sigType
				.toString(16)
				.padStart(2, "0")} (only binary 0x00 / text 0x01 are supported)`
		);
	}

	const hashedPortion = sig.hashedPortion;
	const trailer = new Uint8Array(6);
	trailer[0] = 0x04;
	trailer[1] = 0xff;
	new DataView(trailer.buffer).setUint32(2, hashedPortion.length);

	const hashInput = new Uint8Array(
		signedData.length + hashedPortion.length + 6
	);
	hashInput.set(signedData, 0);
	hashInput.set(hashedPortion, signedData.length);
	hashInput.set(trailer, signedData.length + hashedPortion.length);

	// Fast pre-check: the packet stores the left 16 bits of the signed hash.
	const digest = new Uint8Array(
		await crypto.subtle.digest(hashName, hashInput)
	);
	const left16 = bytesToHex(digest.subarray(0, 2)).toUpperCase();
	const check16 = bytesToHex(sig.hashCheck).toUpperCase();
	if (left16 !== check16) {
		return false;
	}

	const key = await importRsaPublicKey(rsa.n, rsa.e, hashName);
	return crypto.subtle.verify(
		{ name: "RSASSA-PKCS1-v1_5", hash: { name: hashName } },
		key,
		sig.signature,
		hashInput
	);
}

/**
 * Verify a signed commit against the operator's identity and produce the
 * stored record. Throws `CommitVerificationError` if the signature is invalid.
 */
export class CommitVerificationError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "CommitVerificationError";
	}
}

export async function verifySignedCommit(
	input: SignedCommitInput,
	identity: ProxyIdentity
): Promise<StoredCommit> {
	if (!input.signature || !input.signature.includes("BEGIN PGP SIGNATURE")) {
		throw new CommitVerificationError(
			"Missing or invalid signature (expected an armored OpenPGP detached signature)."
		);
	}
	if (typeof input.message !== "string" || input.message.length === 0) {
		throw new CommitVerificationError("Commit `message` is required.");
	}
	if (typeof input.author !== "string" || input.author.length === 0) {
		throw new CommitVerificationError("Commit `author` is required.");
	}
	if (!Number.isFinite(input.timestamp) || input.timestamp <= 0) {
		throw new CommitVerificationError(
			"Commit `timestamp` must be a positive number (ms epoch)."
		);
	}

	const data = canonicalCommitBytes(input);
	let valid: boolean;
	try {
		valid = await verifyDetachedSignature(
			data,
			input.signature,
			identity.publicKeyArmored
		);
	} catch (err) {
		throw new CommitVerificationError(
			`Signature could not be verified: ${
				err instanceof Error ? err.message : String(err)
			}`
		);
	}
	if (!valid) {
		throw new CommitVerificationError(
			"Signature is invalid or was not produced by the operator's identity key."
		);
	}

	const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
	const id = bytesToHex(digest);
	return {
		id,
		message: input.message,
		author: input.author,
		parent: input.parent ?? null,
		timestamp: input.timestamp,
		signature: input.signature.trim(),
		identityFingerprint: identity.fingerprint,
		identityKeyId: identity.keyId,
		verifiedAt: Date.now(),
	};
}

// --- In-memory commit store ------------------------------------------------

/**
 * Bounded, append-only in-memory log of verified commits.
 *
 * This is per-Worker-isolate state (like the identity cache in
 * `src/identity.ts`). It keeps the most recent {@link MAX_COMMITS} commits and
 * deduplicates by commit id (pushing the same signed commit twice is a no-op).
 *
 * For persistence across isolates / deploys, bind a KV namespace as
 * `OPERATOR_COMMITS` and replace `pushCommit`/`listCommits`/`getCommit` with
 * KV-backed implementations (see README). The in-memory store keeps the
 * feature working with zero extra bindings, which suits a template.
 */
const MAX_COMMITS = 256;
const commitLog: StoredCommit[] = [];
const commitIndex = new Map<string, StoredCommit>();

/** Append a verified commit to the log (idempotent on `id`). */
export function pushCommit(commit: StoredCommit): StoredCommit {
	const existing = commitIndex.get(commit.id);
	if (existing) {
		return existing;
	}
	commitLog.push(commit);
	commitIndex.set(commit.id, commit);
	while (commitLog.length > MAX_COMMITS) {
		const evicted = commitLog.shift();
		if (evicted) commitIndex.delete(evicted.id);
	}
	return commit;
}

/** List commits, newest first. */
export function listCommits(limit?: number): StoredCommit[] {
	const all = [...commitLog].reverse();
	return typeof limit === "number" && limit > 0 ? all.slice(0, limit) : all;
}

/** Get a single commit by id. */
export function getCommit(id: string): StoredCommit | null {
	return commitIndex.get(id) ?? null;
}

/** Current number of stored commits (for /health and /config). */
export function commitCount(): number {
	return commitLog.length;
}
