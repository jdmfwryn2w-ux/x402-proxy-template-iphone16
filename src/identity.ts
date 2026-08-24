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
 */

import publicKeyArmored from "../identity/public-key.asc";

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

/** OpenPGP packet tags (RFC 4880 §4.3) — only the ones we parse. */
const PACKET_TAG_PUBLIC_KEY = 6;
const PACKET_TAG_USER_ID = 13;

interface Packet {
	tag: number;
	body: Uint8Array;
}

interface ParsedKey {
	version: number;
	created: number;
	algorithm: number;
	/** Raw public key packet body (used to compute the fingerprint) */
	body: Uint8Array;
}

/**
 * Decode an ASCII-armored OpenPGP block into its raw packet bytes.
 *
 * Strips the armor headers (e.g. `Comment:`), the `-----BEGIN/END-----`
 * markers, and the trailing CRC line (`=xxxx`), then base64-decodes the
 * remaining data.
 *
 * @param armored - An ASCII-armored OpenPGP block
 * @returns Raw binary packet stream
 */
export function decodeArmor(armored: string): Uint8Array {
	const lines = armored.split(/\r?\n/);
	const beginIdx = lines.findIndex((l) => l.startsWith("-----BEGIN PGP"));
	const endIdx = lines.findIndex((l) => l.startsWith("-----END PGP"));
	if (beginIdx === -1 || endIdx === -1) {
		throw new Error("Invalid OpenPGP armor: missing BEGIN/END markers");
	}

	const base64 = lines
		.slice(beginIdx + 1, endIdx)
		.filter(
			(l) =>
				l.trim() !== "" && // skip blank lines
				!l.includes(":") && // skip armor headers (Charset/Comment/Version)
				!l.startsWith("=") // skip the CRC line (e.g. "=+zmV")
		)
		.join("");

	// atob decodes base64 to a binary string; convert to Uint8Array
	const binary = atob(base64);
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	return bytes;
}

/**
 * Read a new-format packet length (RFC 4880 §4.2.2).
 *
 * @returns `{ headerLen, bodyLen }` where `headerLen` includes the tag byte
 *          and all length octets.
 */
function readNewFormatLength(
	data: Uint8Array,
	i: number
): { headerLen: number; bodyLen: number } {
	const first = data[i + 1];
	if (first === undefined) {
		throw new Error("Truncated new-format packet length");
	}
	if (first < 192) {
		// One-octet length
		return { headerLen: 2, bodyLen: first };
	}
	if (first < 224) {
		// Two-octet length
		const second = data[i + 2] ?? 0;
		return {
			headerLen: 3,
			bodyLen: ((first - 192) << 8) + second + 192,
		};
	}
	if (first < 255) {
		// Partial body length — not used for keys we care about
		throw new Error("Partial body lengths are not supported");
	}
	// first === 255: five-octet length
	const bodyLen =
		(((data[i + 2] ?? 0) << 24) >>> 0) +
		((data[i + 3] ?? 0) << 16) +
		((data[i + 4] ?? 0) << 8) +
		(data[i + 5] ?? 0);
	return { headerLen: 6, bodyLen };
}

/**
 * Read an old-format packet length (RFC 4880 §4.2.1).
 *
 * @returns `{ headerLen, bodyLen }` where `headerLen` includes the tag byte
 *          and all length octets. `bodyLen` is null for indeterminate length.
 */
function readOldFormatLength(
	data: Uint8Array,
	i: number
): { headerLen: number; bodyLen: number | null } {
	const headerByte = data[i];
	const lenType = (headerByte ?? 0) & 0x03;
	if (lenType === 0) {
		return { headerLen: 2, bodyLen: data[i + 1] ?? 0 };
	}
	if (lenType === 1) {
		return {
			headerLen: 3,
			bodyLen: ((data[i + 1] ?? 0) << 8) + (data[i + 2] ?? 0),
		};
	}
	if (lenType === 2) {
		return {
			headerLen: 5,
			bodyLen:
				(((data[i + 1] ?? 0) << 24) >>> 0) +
				((data[i + 2] ?? 0) << 16) +
				((data[i + 3] ?? 0) << 8) +
				(data[i + 4] ?? 0),
		};
	}
	// lenType === 3: indeterminate length (runs to end of stream)
	return { headerLen: 1, bodyLen: null };
}

/**
 * Walk the top-level OpenPGP packet stream and return each packet's tag and
 * body. All top-level packets are retained (public key, subkey, user ID,
 * signature, …) so callers can pick the packets they need. Used both to parse
 * a public key (tag 6) for the identity fingerprint and to parse a detached
 * signature (tag 2) for commit verification.
 */
export function parsePackets(data: Uint8Array): Packet[] {
	const packets: Packet[] = [];
	let i = 0;
	while (i < data.length) {
		const headerByte = data[i];
		if (headerByte === undefined || headerByte < 0x80) {
			throw new Error(`Invalid packet header at offset ${i}`);
		}
		const isNewFormat = (headerByte & 0x40) !== 0;
		const tag = isNewFormat ? headerByte & 0x3f : (headerByte & 0x3c) >> 2;

		const { headerLen, bodyLen } = isNewFormat
			? readNewFormatLength(data, i)
			: readOldFormatLength(data, i);

		const bodyStart = i + headerLen;
		const bodyEnd = bodyLen === null ? data.length : bodyStart + bodyLen;
		const body = data.subarray(bodyStart, bodyEnd);

		packets.push({ tag, body });

		i = bodyEnd;
	}
	return packets;
}

/**
 * Parse a Public Key (tag 6) or Public Subkey (tag 14) packet body.
 *
 * Only v4 keys are supported (v6 uses a different fingerprint construction).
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
 * Compute the v4 fingerprint of a public key packet.
 *
 * `fingerprint = SHA-1(0x99 || 2-byte big-endian body length || body)`
 * (RFC 4880 §12.2). The `0x99` prefix is the old-format packet header for a
 * Public Key packet with a two-octet length.
 */
async function computeV4Fingerprint(body: Uint8Array): Promise<string> {
	const prefixed = new Uint8Array(3 + body.length);
	prefixed[0] = 0x99;
	prefixed[1] = (body.length >> 8) & 0xff;
	prefixed[2] = body.length & 0xff;
	prefixed.set(body, 3);

	const digest = await crypto.subtle.digest("SHA-1", prefixed);
	return bytesToHex(new Uint8Array(digest)).toUpperCase();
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

/** Convert a byte array to a lowercase hex string. */
function bytesToHex(bytes: Uint8Array): string {
	return Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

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
