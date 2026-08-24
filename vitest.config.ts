import { defineConfig } from "vitest/config";
import { readFileSync } from "node:fs";

/**
 * Unit tests run in Node (not the Workers pool) because they target the pure
 * OpenPGP verification logic in `src/commits.ts` / `src/identity.ts`, which
 * uses only Web Crypto (available in Node) — no Worker bindings are needed.
 *
 * The bundled operator public key (`identity/public-key.asc`) is imported as a
 * text module by `src/identity.ts` (see the `rules` entry in `wrangler.jsonc`).
 * Under Wrangler that's a build-time Text asset; here a small loader plugin
 * returns the file contents as the default export so the same import resolves.
 */
export default defineConfig({
	test: {
		environment: "node",
		include: ["test/**/*.test.ts"],
	},
	plugins: [
		{
			name: "asc-text-loader",
			load(id) {
				if (id.endsWith(".asc")) {
					const content = readFileSync(id, "utf8");
					return `export default ${JSON.stringify(content)};`;
				}
				return undefined;
			},
		},
	],
});
