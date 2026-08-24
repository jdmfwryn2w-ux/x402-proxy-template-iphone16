import { describe, it, expect } from "vitest";
import { parseIdentity } from "../src/identity";
import bundledKey from "../identity/public-key.asc";

/**
 * Regression guard for the published operator identity fingerprint.
 *
 * The fingerprint is public (it's the deployed proxy's identity, returned by
 * `/__x402/health` and `/__x402/config` and embedded in the identity README).
 * The OpenPGP parsing primitives were consolidated into `src/openpgp.ts`, so
 * this test pins the exact fingerprint/keyId/algorithm the refactored parser
 * produces against the values documented in `identity/README.md` and observed
 * on the live deployment, ensuring a refactor never silently changes the
 * operator's published identity.
 */
describe("bundled operator identity (regression)", () => {
	it("derives the documented fingerprint and key ID", async () => {
		const id = await parseIdentity(bundledKey);
		// Pinned values — see identity/README.md and the live /__x402/health.
		expect(id.fingerprint).toBe("BFB7CF81752D9F616F18578CCD71403B1D04F81D");
		expect(id.fingerprintPretty).toBe(
			"BFB7 CF81 752D 9F61 6F18 578C CD71 403B 1D04 F81D"
		);
		expect(id.keyId).toBe("CD71403B1D04F81D");
		expect(id.keyIdShort).toBe("1D04F81D");
		expect(id.algorithm).toBe(3); // RSA Sign-Only
		expect(id.algorithmName).toBe("RSA Sign-Only");
		expect(id.version).toBe(4);
	});

	it("includes the operator user ID", async () => {
		const id = await parseIdentity(bundledKey);
		expect(id.userIds).toContain(" <hercheldavis.com@icloud.com>");
	});
});
