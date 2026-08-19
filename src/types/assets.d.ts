/**
 * Module declarations for non-JS assets imported as text via Wrangler's
 * `rules` configuration (type: "Text"). This lets the Worker import the
 * bundled OpenPGP public key directly from `identity/public-key.asc`
 * without duplicating its contents in source.
 *
 * The matching `rules` entry is configured in `wrangler.jsonc`.
 */

declare module "*.asc" {
	const content: string;
	export default content;
}
