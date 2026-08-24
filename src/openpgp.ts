/**
 * Shared OpenPGP packet-parsing primitives (RFC 4880).
 *
 * Used by {@link "./identity"} (identity-fingerprint derivation) and
 * {@link "./commits"} (detached-signature verification) so neither module
 * duplicates the other's low-level parsing.
 *
 * Everything here is dependency-free and uses Web Crypto where hashing is
 * needed, matching the "no dependencies" style of the rest of the proxy.
 */

/** A parsed top-level OpenPGP packet: its tag and raw body bytes. */
export interface Packet {
	tag: number;
	body: Uint8Array;
}

/** OpenPGP packet tags (RFC 4880 §4.3) — only the ones we parse. */
export const PACKET_TAG_SIGNATURE = 2;
export const PACKET_TAG_PUBLIC_KEY = 6;
export const PACKET_TAG_USER_ID = 13;
export const PACKET_TAG_PUBLIC_SUBKEY = 14;

/** Public-key algorithm IDs (RFC 4880 §9.1) we can verify with RSA. */
export const PK_ALGO_RSA_ENCRYPT_OR_SIGN = 1;
export const PK_ALGO_RSA_SIGN_ONLY = 3;

/** Hash algorithm ID → Web Crypto hash name (RFC 4880 §9.4). */
export const HASH_WEB: Record<number, string> = {
	2: "SHA-1",
	8: "SHA-256",
	9: "SHA-384",
	10: "SHA-512",
	11: "SHA-224",
};

/**
 * Decode an ASCII-armored OpenPGP block into its raw packet bytes.
 *
 * Strips the armor headers (e.g. `Comment:`), the `-----BEGIN/END-----`
 * markers, and the trailing CRC line (`=xxxx`), then base64-decodes the
 * remaining data.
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
 * signature, …) so callers can pick the packets they need — e.g. a public
 * key (tag 6) for the identity fingerprint, or a signature (tag 2) for
 * commit verification.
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

/** Read a big-endian unsigned MPI from `data` at `offset` (RFC 4880 §3.2). */
export function readMPI(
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

/** Convert a byte array to a lowercase hex string. */
export function bytesToHex(bytes: Uint8Array): string {
	return Array.from(bytes)
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

/** Strip leading zero octets so a big-endian integer is minimally encoded (JWK). */
export function stripLeadingZeros(bytes: Uint8Array): Uint8Array {
	let i = 0;
	while (i < bytes.length - 1 && bytes[i] === 0) i++;
	return bytes.subarray(i);
}

/** Base64url-encode a byte array (for JWK RSA parameters). */
export function bytesToBase64Url(bytes: Uint8Array): string {
	const binary = Array.from(bytes, (b) => String.fromCharCode(b)).join("");
	return btoa(binary)
		.replace(/\+/g, "-")
		.replace(/\//g, "_")
		.replace(/=+$/, "");
}

/** Parsed RSA material from a Public Key (tag 6) or Subkey (tag 14) packet body. */
export interface ParsedRsaPublicKey {
	version: number;
	created: number;
	algorithm: number;
	/** RSA modulus. */
	n: Uint8Array;
	/** RSA exponent. */
	e: Uint8Array;
}

/**
 * Parse a v4 Public Key (tag 6) or Public Subkey (tag 14) packet body and
 * extract the RSA modulus `n` and exponent `e`. Both packets share the same
 * body layout (RFC 4880 §5.5.2):
 *
 *   1 octet  version
 *   4 octets creation time (big-endian seconds since epoch)
 *   1 octet  algorithm ID
 *   ...      algorithm-specific key material
 *
 * Only v4 RSA keys (algorithm 1 or 3) are supported — which covers the
 * bundled operator key (RSA Sign-Only) and its signing subkey.
 */
export function parseRsaPublicKeyBody(body: Uint8Array): ParsedRsaPublicKey {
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
	if (
		algorithm !== PK_ALGO_RSA_ENCRYPT_OR_SIGN &&
		algorithm !== PK_ALGO_RSA_SIGN_ONLY
	) {
		throw new Error(
			`Unsupported public-key algorithm: ${algorithm} (only RSA is supported)`
		);
	}
	let off = 6;
	const n = readMPI(body, off);
	off = n.next;
	const e = readMPI(body, off);
	return { version, created, algorithm, n: n.value, e: e.value };
}

/** RSA key material collected from a public-key block, for signature verification. */
export interface RsaKeyMaterial {
	/** `"primary"` (tag 6) or `"subkey"` (tag 14). */
	kind: "primary" | "subkey";
	n: Uint8Array;
	e: Uint8Array;
}

/**
 * Collect RSA key material from every Public Key (tag 6) and Public Subkey
 * (tag 14) packet in an armored public-key block. Non-RSA packets are skipped.
 *
 * A commit may be signed by the primary key *or* by a signing subkey, so
 * verification tries every candidate (see {@link "./commits"}).
 */
export function collectRsaKeyMaterial(packets: Packet[]): RsaKeyMaterial[] {
	const out: RsaKeyMaterial[] = [];
	for (const p of packets) {
		if (p.tag !== PACKET_TAG_PUBLIC_KEY && p.tag !== PACKET_TAG_PUBLIC_SUBKEY) {
			continue;
		}
		try {
			const k = parseRsaPublicKeyBody(p.body);
			out.push({
				kind: p.tag === PACKET_TAG_PUBLIC_KEY ? "primary" : "subkey",
				n: k.n,
				e: k.e,
			});
		} catch {
			// Non-RSA key or subkey — skip; we only verify RSA signatures.
		}
	}
	return out;
}

/**
 * Compute the v4 fingerprint of a public key packet body.
 *
 * `fingerprint = SHA-1(0x99 || 2-byte big-endian body length || body)`
 * (RFC 4880 §12.2). The `0x99` prefix is the old-format packet header for a
 * Public Key packet with a two-octet length. Used by {@link "./identity"} to
 * derive the published identity fingerprint and key IDs.
 */
export async function computeV4Fingerprint(body: Uint8Array): Promise<string> {
	const prefixed = new Uint8Array(3 + body.length);
	prefixed[0] = 0x99;
	prefixed[1] = (body.length >> 8) & 0xff;
	prefixed[2] = body.length & 0xff;
	prefixed.set(body, 3);

	const digest = await crypto.subtle.digest("SHA-1", prefixed);
	return bytesToHex(new Uint8Array(digest)).toUpperCase();
}
