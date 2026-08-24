import { Hono } from "hono";
import { setCookie } from "hono/cookie";
import { createProtectedRoute, type ProtectedRouteConfig } from "./auth";
import { generateJWT } from "./jwt";
import { hasBotManagementException } from "./bot-management";
import { getIdentity, type ProxyIdentity } from "./identity";
import {
	verifySignedCommit,
	pushCommit,
	listCommits,
	getCommit,
	commitCount,
	type SignedCommitInput,
	CommitVerificationError,
} from "./commits";
import type { AppContext, Env } from "./env";

const app = new Hono<AppContext>();

/**
 * Built-in protected paths that always require payment
 * These are used for testing and don't need to be configured
 */
const BUILTIN_PROTECTED_PATHS: ProtectedRouteConfig[] = [
	{
		pattern: "/__x402/protected",
		price: "$0.01",
		description: "Access to test protected endpoint",
	},
];

/**
 * Built-in public paths that don't require payment
 * These are used for testing and don't need to be configured
 */
const BUILT_IN_PUBLIC_PATHS = [
	"/__x402/health",
	"/__x402/config",
	"/__x402/identity",
	"/__x402/commits",
];

/**
 * Proxy a request to the origin server.
 *
 * Three modes:
 * 1. Service Binding (ORIGIN_SERVICE bound): Calls the bound Worker directly.
 *    Best for Worker-to-Worker communication within the same account.
 *    No network hop, faster than URL-based approaches.
 *
 * 2. External Origin (ORIGIN_URL set): Rewrites the URL to the specified origin
 *    while preserving the original Host header. This allows proxying to another
 *    Worker on a Custom Domain or any external service.
 *
 * 3. DNS-based (default): Uses fetch(request) which routes to the origin server
 *    defined in your DNS records. Best for traditional backends.
 */
async function proxyToOrigin(request: Request, env: Env): Promise<Response> {
	// Service Binding: call the bound Worker directly (highest priority)
	if (env.ORIGIN_SERVICE) {
		return env.ORIGIN_SERVICE.fetch(request);
	}

	if (env.ORIGIN_URL) {
		// External Origin mode: rewrite URL to target origin
		const originalUrl = new URL(request.url);
		const targetUrl = new URL(env.ORIGIN_URL);

		const proxiedUrl = new URL(request.url);
		proxiedUrl.hostname = targetUrl.hostname;
		proxiedUrl.protocol = targetUrl.protocol;
		proxiedUrl.port = targetUrl.port;

		const response = await fetch(proxiedUrl, {
			method: request.method,
			headers: request.headers, // Preserves original Host header
			body: request.body,
			redirect: "manual", // Handle redirects ourselves to rewrite Location headers
		});

		// Rewrite Location header in redirects to keep user on the proxy domain
		// We rewrite ALL redirects to stay on the proxy, regardless of where the origin
		// tries to send the user (e.g., cloudflare.com -> www.cloudflare.com)
		const location = response.headers.get("Location");
		if (location) {
			try {
				const locationUrl = new URL(location, proxiedUrl);

				// Rewrite the location to point back to the proxy
				locationUrl.hostname = originalUrl.hostname;
				locationUrl.protocol = originalUrl.protocol;
				locationUrl.port = originalUrl.port;

				const newHeaders = new Headers(response.headers);
				newHeaders.set("Location", locationUrl.toString());

				return new Response(response.body, {
					status: response.status,
					statusText: response.statusText,
					headers: newHeaders,
				});
			} catch {
				// If URL parsing fails, return response as-is
			}
		}

		return response;
	}

	// DNS-based mode: forward request as-is to origin defined in DNS
	return fetch(request);
}

/**
 * Check if a path matches a route pattern
 * Supports exact matches and prefix matches with /* wildcard
 */
function pathMatchesPattern(path: string, pattern: string): boolean {
	if (pattern.endsWith("/*")) {
		return path.startsWith(pattern.slice(0, -2));
	}
	return path === pattern;
}

/**
 * Helper to find the protected route config for a given path
 * Includes both built-in protected routes and configured patterns
 */
function findProtectedRouteConfig(
	path: string,
	patterns: ProtectedRouteConfig[]
): ProtectedRouteConfig | null {
	// Check built-in protected routes first, then configured patterns
	const allRoutes = [...BUILTIN_PROTECTED_PATHS, ...patterns];
	return (
		allRoutes.find((config) => pathMatchesPattern(path, config.pattern)) ?? null
	);
}

/**
 * Load the proxy operator's identity (OpenPGP public key + fingerprint).
 *
 * Returns null if the identity cannot be parsed (e.g. an invalid
 * `IDENTITY_PUBLIC_KEY` override), so built-in endpoints can degrade
 * gracefully instead of erroring.
 */
async function safeIdentity(env: Env): Promise<ProxyIdentity | null> {
	try {
		return await getIdentity(env.IDENTITY_PUBLIC_KEY);
	} catch (err) {
		console.error("[x402-proxy] Failed to load proxy identity:", err);
		return null;
	}
}

/**
 * Main proxy handler - intercepts protected routes, proxies everything else
 * Note: This middleware runs for all routes, but route handlers below can still
 * take precedence by being registered after this middleware
 */
app.use("*", async (c, next) => {
	const path = c.req.path;
	const protectedPatterns = c.env.PROTECTED_PATTERNS || [];

	// Special handling for built-in endpoints
	// These are handled by route handlers below, not proxied
	if (
		BUILT_IN_PUBLIC_PATHS.includes(path) ||
		path.startsWith("/__x402/commits/")
	) {
		return next(); // Let the route handler below handle it
	}

	// Check if this path is protected (including /__x402/protected)
	const protectedConfig = findProtectedRouteConfig(path, protectedPatterns);
	if (protectedConfig) {
		// Bot Management Filtering: check if request has exception (human or excepted bot)
		if (hasBotManagementException(c.req.raw, protectedConfig)) {
			if (path === "/__x402/protected") {
				return next();
			}
			return proxyToOrigin(c.req.raw, c.env);
		}

		// Ensure JWT_SECRET is configured before processing protected routes
		if (!c.env.JWT_SECRET) {
			return c.json(
				{
					error:
						"Server misconfigured: JWT_SECRET not set. See README for setup instructions.",
				},
				500
			);
		}

		// Use the protected route middleware
		const protectedMiddleware = createProtectedRoute(protectedConfig);
		let jwtToken = "";

		const result = await protectedMiddleware(c, async () => {
			// After successful auth, check if we need to issue a cookie
			const hasExistingAuth = c.get("auth");

			if (!hasExistingAuth) {
				// This is a new payment - generate JWT cookie
				// Note: This runs after payment verification but BEFORE settlement.
				// We'll check if settlement succeeded before actually using the token.
				jwtToken = await generateJWT(c.env.JWT_SECRET, 3600);
			}

			// Do nothing here - we'll proxy after middleware returns
		});

		// If middleware returned a response (e.g., 402), return it
		if (result) {
			return result;
		}

		// Check if the payment middleware set an error response (e.g., settlement failed)
		// The x402-hono middleware sets c.res to a 402 if settlement fails, even though
		// it doesn't return a Response object. We must check c.res status and discard
		// the JWT token if payment didn't fully complete.
		if (c.res && c.res.status >= 400) {
			// Payment verification succeeded but settlement failed - don't grant access
			return c.res;
		}

		if (path === "/__x402/protected") {
			// If we generated a JWT token, set the cookie BEFORE calling next()
			// so it's included in the response that Hono builds
			if (jwtToken) {
				setCookie(c, "auth_token", jwtToken, {
					httpOnly: true,
					secure: true,
					sameSite: "Strict",
					maxAge: 3600,
					path: "/",
				});
			}

			await next();
			return c.res;
		}

		// Proxy the authenticated request to origin
		const originResponse = await proxyToOrigin(c.req.raw, c.env);

		// If we generated a JWT token, add it as a cookie to the response
		if (jwtToken) {
			// Use Hono's setCookie to generate the proper Set-Cookie header
			setCookie(c, "auth_token", jwtToken, {
				httpOnly: true,
				secure: true,
				sameSite: "Strict",
				maxAge: 3600,
				path: "/",
			});

			// Clone the origin response and add our cookie header
			const newResponse = new Response(originResponse.body, {
				status: originResponse.status,
				statusText: originResponse.statusText,
				headers: new Headers(originResponse.headers),
			});

			// Copy Set-Cookie headers from Hono context to our response
			// Use getSetCookie() to properly handle multiple Set-Cookie headers
			const setCookieHeaders = c.res.headers.getSetCookie();
			for (const cookie of setCookieHeaders) {
				newResponse.headers.append("Set-Cookie", cookie);
			}

			return newResponse;
		}

		// Otherwise, return origin response as-is
		return originResponse;
	}

	// Proxy unprotected routes directly to origin
	return proxyToOrigin(c.req.raw, c.env);
});

/**
 * Built-in test endpoint - always public, never requires payment
 * Used for health checks and testing proxy functionality
 */
app.get("/__x402/health", async (c) => {
	const identity = await safeIdentity(c.env);
	return c.json({
		status: "ok",
		proxy: "x402-proxy",
		message: "This endpoint is always public",
		timestamp: Date.now(),
		identityFingerprint: identity?.fingerprint ?? null,
		identityKeyId: identity?.keyId ?? null,
		commitsUrl: "/__x402/commits",
		commitCount: commitCount(),
	});
});

/**
 * Config status endpoint - shows current configuration (no secrets exposed)
 * Useful for debugging and verifying deployment
 */
app.get("/__x402/config", async (c) => {
	const patterns = (c.env.PROTECTED_PATTERNS || []) as ProtectedRouteConfig[];
	const botFilteringEnabled = patterns.some(
		(p) => p.bot_score_threshold !== undefined
	);
	const identity = await safeIdentity(c.env);

	return c.json({
		network: c.env.NETWORK,
		payTo: c.env.PAY_TO ? `***${c.env.PAY_TO.slice(-6)}` : null,
		hasOriginUrl: !!c.env.ORIGIN_URL,
		hasOriginService: !!c.env.ORIGIN_SERVICE,
		protectedPatterns: patterns.map((p) => ({
			pattern: p.pattern,
			botManagementFiltering:
				p.bot_score_threshold !== undefined
					? {
							threshold: p.bot_score_threshold,
							exceptionsCount: p.except_detection_ids?.length ?? 0,
						}
					: null,
		})),
		botManagementFiltering: botFilteringEnabled,
		identity: identity
			? {
					fingerprint: identity.fingerprint,
					fingerprintPretty: identity.fingerprintPretty,
					keyId: identity.keyId,
					algorithm: identity.algorithmName,
					userIds: identity.userIds,
					publicKeyUrl: "/__x402/identity",
				}
			: null,
		commits: {
			count: commitCount(),
			url: "/__x402/commits",
			latestId: listCommits(1)[0]?.id ?? null,
			verifiedBy: identity
				? {
						fingerprint: identity.fingerprint,
						keyId: identity.keyId,
					}
				: null,
		},
	});
});

/**
 * Identity endpoint - exposes the proxy operator's OpenPGP identity.
 *
 * Returns the full identity (fingerprint, key ID, algorithm, creation time,
 * user IDs, and armored public key) as JSON by default. Request the armored
 * public key directly with `?format=pgp` or `Accept: application/pgp-keys`
 * (compatible with `gpg --fetch-keys`).
 *
 * This endpoint is always public: a public key is not secret, and exposing
 * the fingerprint lets clients verify the proxy operator's identity before
 * paying for access.
 */
app.get("/__x402/identity", async (c) => {
	const identity = await safeIdentity(c.env);
	if (!identity) {
		return c.json({ error: "Proxy identity not configured or invalid." }, 503);
	}

	const accept = c.req.header("Accept") ?? "";
	const wantsAscii =
		c.req.query("format") === "pgp" ||
		c.req.query("format") === "ascii" ||
		accept.includes("application/pgp-keys");

	if (wantsAscii) {
		return new Response(identity.publicKeyArmored + "\n", {
			status: 200,
			headers: {
				"Content-Type": "application/pgp-keys; charset=utf-8",
				"Cache-Control": "public, max-age=3600",
			},
		});
	}

	return c.json(identity, 200, {
		"Cache-Control": "public, max-age=3600",
	});
});

/**
 * Built-in test endpoint - always protected, always requires payment
 * Used for testing payment flow without needing to configure protected patterns
 * This endpoint serves content directly (not proxied to origin)
 */
app.get("/__x402/protected", (c) => {
	return c.json({
		message: "Premium content accessed!",
		timestamp: Date.now(),
		note: "This endpoint always requires payment or valid authentication cookie",
	});
});

/**
 * Commit log — pull: list verified operator commits (newest first).
 *
 * Always public. The log is verified, not secret: each entry carries the
 * operator's signature and the fingerprint of the key that verified it, so a
 * client can re-verify independently using the public key at
 * `/__x402/identity`.
 */
app.get("/__x402/commits", (c) => {
	const limitRaw = c.req.query("limit");
	let limit: number | undefined;
	if (limitRaw) {
		const n = Number.parseInt(limitRaw, 10);
		if (Number.isFinite(n) && n > 0) limit = n;
	}
	return c.json({ commits: listCommits(limit) }, 200, {
		"Cache-Control": "no-store",
	});
});

/**
 * Commit log — pull: a single verified commit by id.
 */
app.get("/__x402/commits/:id", (c) => {
	const commit = getCommit(c.req.param("id"));
	if (!commit) {
		return c.json({ error: "Commit not found." }, 404);
	}
	return c.json(commit, 200, { "Cache-Control": "no-store" });
});

/**
 * Commit log — push: submit a signed operator commit for verification.
 *
 * The body is a {@link SignedCommitInput}: a commit payload plus an armored
 * OpenPGP detached signature over its canonical bytes (see
 * `src/commits.ts`). The Worker verifies the signature against the bundled
 * operator public key and, only if valid, appends the commit to the log.
 * Invalid signatures are rejected with 401.
 *
 * Always public (no payment): authorization *is* the signature. Only the
 * holder of the operator private key (in the Vultisig vault) can produce a
 * commit the Worker will accept.
 */
app.post("/__x402/commits", async (c) => {
	const identity = await safeIdentity(c.env);
	if (!identity) {
		return c.json({ error: "Proxy identity not configured or invalid." }, 503);
	}

	let input: unknown;
	try {
		input = await c.req.json();
	} catch {
		return c.json({ error: "Request body must be JSON." }, 400);
	}

	const parsed = input as Partial<SignedCommitInput>;
	if (
		typeof parsed?.message !== "string" ||
		typeof parsed?.author !== "string" ||
		typeof parsed?.timestamp !== "number" ||
		typeof parsed?.signature !== "string"
	) {
		return c.json(
			{
				error:
					"Body must include string `message`, `author`, `signature` and numeric `timestamp`.",
			},
			400
		);
	}
	if (
		parsed.parent !== undefined &&
		parsed.parent !== null &&
		typeof parsed.parent !== "string"
	) {
		return c.json({ error: "`parent` must be a string or null." }, 400);
	}

	let commit;
	try {
		commit = await verifySignedCommit(
			{
				message: parsed.message,
				author: parsed.author,
				parent: parsed.parent,
				timestamp: parsed.timestamp,
				signature: parsed.signature,
			},
			identity
		);
	} catch (err) {
		const status = err instanceof CommitVerificationError ? 401 : 400;
		return c.json(
			{ error: err instanceof Error ? err.message : "Verification failed." },
			status
		);
	}

	const stored = pushCommit(commit);
	const wasNew = stored.verifiedAt === commit.verifiedAt;
	return c.json(stored, wasNew ? 201 : 200, {
		"Cache-Control": "no-store",
	});
});

export default app;
