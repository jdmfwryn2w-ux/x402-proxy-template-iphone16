import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";
import {
	canonicalCommitBytes,
	verifyDetachedSignature,
	verifySignedCommit,
	pushCommit,
	listCommits,
	getCommit,
	commitCount,
	CommitVerificationError,
	type SignedCommitInput,
} from "../src/commits";
import { parseIdentity, type ProxyIdentity } from "../src/identity";

const fixtures = JSON.parse(
	readFileSync(
		new URL("./fixtures/commits-fixtures.json", import.meta.url),
		"utf8"
	)
) as {
	publicKeyArmored: string;
	commit: {
		message: string;
		author: string;
		parent: string;
		timestamp: number;
	};
	signature: string;
};

// A second fixture set: the same operator signed WITH A SUBKEY (primary =
// certify-only, subkey = sign). Proves verifyDetachedSignature accepts
// subkey-signed commits, which is the real-world case for keys like the
// bundled operator key that carry a signing subkey.
const subkeyFixtures = JSON.parse(
	readFileSync(
		new URL("./fixtures/commits-subkey-fixtures.json", import.meta.url),
		"utf8"
	)
) as typeof fixtures;

function sha256Hex(bytes: Uint8Array): Promise<string> {
	return webcrypto.subtle.digest("SHA-256", bytes).then((d) =>
		Array.from(new Uint8Array(d))
			.map((b) => b.toString(16).padStart(2, "0"))
			.join("")
	);
}

// Expected deterministic commit id = SHA-256 of the canonical commit bytes.
async function expectedId(payload: SignedCommitInput): Promise<string> {
	return sha256Hex(canonicalCommitBytes(payload));
}

let identity: ProxyIdentity;

async function getIdentity(): Promise<ProxyIdentity> {
	if (!identity) {
		identity = await parseIdentity(fixtures.publicKeyArmored);
	}
	return identity;
}

describe("canonicalCommitBytes", () => {
	it("is deterministic and line-based with the message last", () => {
		const payload = fixtures.commit;
		const bytes = canonicalCommitBytes(payload);
		const text = new TextDecoder().decode(bytes);
		expect(text).toBe(
			`${payload.parent}\n${payload.author}\n${payload.timestamp}\n${payload.message}`
		);
		// same input -> same bytes
		expect(canonicalCommitBytes(payload)).toEqual(bytes);
	});

	it("treats null and undefined parent the same (empty)", () => {
		const a = canonicalCommitBytes({ ...fixtures.commit, parent: null });
		const b = canonicalCommitBytes({ ...fixtures.commit, parent: undefined });
		const c = canonicalCommitBytes({ ...fixtures.commit, parent: "" });
		expect(a).toEqual(b);
		expect(b).toEqual(c);
	});
});

describe("verifyDetachedSignature", () => {
	it("accepts the operator's real gpg signature over the canonical bytes", async () => {
		const data = canonicalCommitBytes(fixtures.commit);
		const ok = await verifyDetachedSignature(
			data,
			fixtures.signature,
			fixtures.publicKeyArmored
		);
		expect(ok).toBe(true);
	});

	it("rejects tampered commit data", async () => {
		const data = canonicalCommitBytes({
			...fixtures.commit,
			message: fixtures.commit.message + " tampered",
		});
		const ok = await verifyDetachedSignature(
			data,
			fixtures.signature,
			fixtures.publicKeyArmored
		);
		expect(ok).toBe(false);
	});

	it("rejects a signature from a different key", async () => {
		// Use the bundled operator public key (different from the test fixture key)
		const bundled = (await import("../identity/public-key.asc"))
			.default as string;
		const data = canonicalCommitBytes(fixtures.commit);
		const ok = await verifyDetachedSignature(data, fixtures.signature, bundled);
		expect(ok).toBe(false);
	});

	it("accepts a commit signed by a signing SUBKEY (not the primary)", async () => {
		// gpg picked the subkey to make this signature, so the primary key alone
		// cannot verify it — collectRsaKeyMaterial must include the subkey.
		const data = canonicalCommitBytes(subkeyFixtures.commit);
		const ok = await verifyDetachedSignature(
			data,
			subkeyFixtures.signature,
			subkeyFixtures.publicKeyArmored
		);
		expect(ok).toBe(true);
	});
});

describe("verifySignedCommit", () => {
	it("returns a stored commit for a valid signature, with a deterministic id", async () => {
		const id = await getIdentity();
		const input: SignedCommitInput = {
			message: fixtures.commit.message,
			author: fixtures.commit.author,
			parent: fixtures.commit.parent || null,
			timestamp: fixtures.commit.timestamp,
			signature: fixtures.signature,
		};
		const stored = await verifySignedCommit(input, id);
		expect(stored.id).toBe(await expectedId(input));
		expect(stored.id).toMatch(/^[0-9a-f]{64}$/);
		expect(stored.message).toBe(fixtures.commit.message);
		expect(stored.identityFingerprint).toBe(id.fingerprint);
		expect(stored.identityKeyId).toBe(id.keyId);
		expect(stored.signature).toBe(fixtures.signature.trim());
	});

	it("rejects a tampered message", async () => {
		const id = await getIdentity();
		await expect(
			verifySignedCommit(
				{
					message: "not the signed message",
					author: fixtures.commit.author,
					parent: fixtures.commit.parent || null,
					timestamp: fixtures.commit.timestamp,
					signature: fixtures.signature,
				},
				id
			)
		).rejects.toBeInstanceOf(CommitVerificationError);
	});

	it("rejects a garbage signature", async () => {
		const id = await getIdentity();
		await expect(
			verifySignedCommit(
				{
					message: fixtures.commit.message,
					author: fixtures.commit.author,
					timestamp: fixtures.commit.timestamp,
					signature:
						"-----BEGIN PGP SIGNATURE-----\nnot real\n-----END PGP SIGNATURE-----",
				},
				id
			)
		).rejects.toBeInstanceOf(CommitVerificationError);
	});

	it("rejects missing fields", async () => {
		const id = await getIdentity();
		await expect(
			verifySignedCommit(
				{
					message: "",
					author: fixtures.commit.author,
					timestamp: fixtures.commit.timestamp,
					signature: fixtures.signature,
				},
				id
			)
		).rejects.toBeInstanceOf(CommitVerificationError);
	});
});

describe("in-memory commit store", () => {
	it("stores, lists, and retrieves commits; push is idempotent", async () => {
		const id = await getIdentity();
		// Verify a commit (signature is over fixtures.commit) and exercise the
		// store with the resulting verified record.
		const verified = await verifySignedCommit(
			{
				message: fixtures.commit.message,
				author: fixtures.commit.author,
				parent: fixtures.commit.parent || null,
				timestamp: fixtures.commit.timestamp,
				signature: fixtures.signature,
			},
			id
		);
		const before = commitCount();
		const first = pushCommit(verified);
		expect(first.isNew).toBe(true);
		expect(commitCount()).toBe(before + 1);
		// idempotent: pushing the same commit again does not grow the log and
		// reports isNew: false.
		const again = pushCommit(verified);
		expect(again.isNew).toBe(false);
		expect(commitCount()).toBe(before + 1);
		expect(listCommits()[0].id).toBe(first.commit.id);
		expect(getCommit(first.commit.id)).toEqual(first.commit);
		expect(getCommit("does-not-exist")).toBeNull();
	});

	it("lists newest first and honors a limit", async () => {
		const id = await getIdentity();
		// Push synthetic verified commits directly to exercise ordering/limit
		// without depending on additional signed fixtures.
		for (let i = 0; i < 5; i++) {
			pushCommit({
				id: `synthetic-${i}`,
				message: `synthetic ${i}`,
				author: "x",
				parent: null,
				timestamp: i,
				signature: "sig",
				identityFingerprint: id.fingerprint,
				identityKeyId: id.keyId,
				verifiedAt: 1000 + i,
			});
		}
		const all = listCommits();
		// newest (last pushed) first
		expect(all[0].id).toBe("synthetic-4");
		expect(listCommits(2).length).toBe(2);
	});
});
