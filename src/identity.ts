/**
 * Proxy Identity Fingerprint
 *
 * Derives a verifiable cryptographic identity for the proxy operator from a
 * bundled OpenPGP public key. The key's fingerprint is exposed as the proxy's
 * "identity fingerprint" so that clients and payers can verify who operates
 * the proxy before paying for access.
 *
 * The fingerprint is computed at runtime by parsing the OpenPGP public key
 * packet (RFC 4880) and applying the v4 fingerprint construction
 * (SHA-1 over `0x99 || 2-byte length || packet body`) using Web Crypto. The
 * result is cached for the lifetime of the Worker isolate.
 *
 * The public key is bundled in `identity/public-key.asc` and imported as a
 * text module (see `wrangler.jsonc` `rules`). It can be overridden at deploy
 * time via the `IDENTITY_PUBLIC_KEY` environment variable.
 *
 * Low-level OpenPGP parsing (armor decoding, packet walking, MPI reading,
 * v4 fingerprint computation) lives in [`./openpgp`](./openpgp) and is shared
 * with [`./commits`](./commits), which verifies operator-signed commits
 * against the same key material.
 */

import publicKeyArmored from "../identity/public-key.asc";
import {
	decodeArmor,
	parsePackets,
	computeV4Fingerprint,
	PACKET_TAG_PUBLIC_KEY,
	PACKET_TAG_USER_ID,
} from "./openpgp";

/**
 * The proxy operator's identity material.
 */
export interface ProxyIdentity {
	/** Armored OpenPGP public key block (ASCII) */
	publicKeyArmored: string;
	/** 40-character hex v4 fingerprint (no separators, uppercase) */
	fingerprint: string;
	/** Pretty-printed fingerprint, groups of 4 separated by spaces (gpg-style) */
	fingerprintPretty: string;
	/** Long key ID (16 hex chars) = last 8 bytes of the fingerprint */
	keyId: string;
	/** Short key ID (8 hex chars) = last 4 bytes of the fingerprint */
	keyIdShort: string;
	/** OpenPGP key version (4 for v4 keys) */
	version: number;
	/** Public-key algorithm ID (RFC 4880 §9.1) */
	algorithm: number;
	/** Human-readable public-key algorithm name */
	algorithmName: string;
	/** Key creation time (seconds since the Unix epoch) */
	created: number;
	/** Key creation time (ISO 8601, UTC) */
	createdIso: string;
	/** User ID strings from the key (e.g. `Name <email@example.com>`) */
	userIds: string[];
}

/**
 * Public-key algorithm IDs from RFC 4880 §9.1.
 * Only the common algorithms are listed; unknown IDs fall back to a label.
 */
const PUBLIC_KEY_ALGORITHMS: Record<number, string> = {
	1: "RSA (Encrypt or Sign)",
	2: "RSA Encrypt-Only",
	3: "RSA Sign-Only",
	17: "DSA",
	18: "ECDH",
	19: "ECDSA",
	22: "EdDSA",
	25: "X25519",
};

interface ParsedKey {
	version: number;
	created: number;
	algorithm: number;
	/** Raw public key packet body (used to compute the fingerprint) */
	body: Uint8Array;
}

/**
 * Parse a Public Key (tag 6) packet body for identity metadata.
 *
 * Unlike {@link parseRsaPublicKeyBody} (in `./openpgp`), this is
 * algorithm-agnostic: it reads only the version, creation time, and algorithm
 * ID, retaining the full body so the fingerprint can be computed over it.
 * This lets the identity endpoint describe any v4 key, not just RSA.
 *
 * Body layout (RFC 4880 §5.5.2):
 *   1 octet  version
 *   4 octets creation time (big-endian seconds since epoch)
 *   1 octet  algorithm ID
 *   ...      algorithm-specific key material
 */
function parsePublicKeyPacket(body: Uint8Array): ParsedKey {
	const version = body[0];
	if (version !== 4) {
		throw new Error(
			`Unsupported OpenPGP key version: ${version} (only v4 is supported)`
		);
	}
	// Big-endian uint32 at offset 1
	const created =
		(((body[1] ?? 0) << 24) >>> 0) +
		((body[2] ?? 0) << 16) +
		((body[3] ?? 0) << 8) +
		(body[4] ?? 0);
	const algorithm = body[5] ?? 0;
	return { version, created, algorithm, body };
}

/**
 * Parse an ASCII-armored OpenPGP public key into a {@link ProxyIdentity}.
 *
 * @param armored - The armored public key block
 * @returns The parsed identity (fingerprint, key ID, algorithm, user IDs, ...)
 */
export async function parseIdentity(armored: string): Promise<ProxyIdentity> {
	const data = decodeArmor(armored);
	const packets = parsePackets(data);

	const publicKeyPacket = packets.find((p) => p.tag === PACKET_TAG_PUBLIC_KEY);
	if (!publicKeyPacket) {
		throw new Error("No Public Key packet (tag 6) found in armored block");
	}

	const parsed = parsePublicKeyPacket(publicKeyPacket.body);
	const fingerprint = await computeV4Fingerprint(parsed.body);

	// Key IDs are the low-order bytes of the fingerprint (RFC 4880 §12.2).
	const keyId = fingerprint.slice(-16);
	const keyIdShort = fingerprint.slice(-8);

	const userIds = packets
		.filter((p) => p.tag === PACKET_TAG_USER_ID)
		.map((p) => new TextDecoder().decode(p.body));

	return {
		publicKeyArmored: armored.trim(),
		fingerprint,
		fingerprintPretty: formatFingerprint(fingerprint),
		keyId,
		keyIdShort,
		version: parsed.version,
		algorithm: parsed.algorithm,
		algorithmName:
			PUBLIC_KEY_ALGORITHMS[parsed.algorithm] ??
			`Unknown (${parsed.algorithm})`,
		created: parsed.created,
		createdIso: new Date(parsed.created * 1000).toISOString(),
		userIds,
	};
}

/**
 * Pretty-print a hex fingerprint in groups of 4 separated by spaces,
 * matching the format `gpg --fingerprint` produces.
 *
 * @param fingerprint - A hex fingerprint (any case, no separators)
 * @returns e.g. `BFB7 CF81 752D ...`
 */
export function formatFingerprint(fingerprint: string): string {
	return fingerprint
		.toUpperCase()
		.replace(/[^0-9A-F]/g, "")
		.replace(/(.{4})/g, "$1 ")
		.trim();
}

// `bytesToHex` is re-exported so callers that imported it from `./identity`
// before the helpers were consolidated into `./openpgp` keep working.
export { bytesToHex } from "./openpgp";

// --- Cached accessor for the Worker ----------------------------------------

let cachedIdentity: ProxyIdentity | null = null;

/**
 * Get the proxy identity, computing it once from the bundled public key and
 * caching the result for the lifetime of the isolate.
 *
 * @param overrideArmored - Optional override (e.g. from the
 *   `IDENTITY_PUBLIC_KEY` env var). When provided, the result is computed
 *   fresh and not cached, so the bundled key remains the cached default.
 * @returns The proxy identity
 */
export async function getIdentity(
	overrideArmored?: string
): Promise<ProxyIdentity> {
	if (overrideArmored) {
		return parseIdentity(overrideArmored);
	}
	if (!cachedIdentity) {
		cachedIdentity = await parseIdentity(publicKeyArmored);
	}
	return cachedIdentity;
}
