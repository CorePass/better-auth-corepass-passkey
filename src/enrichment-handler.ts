/**
 * webauthn/data endpoints:
 * - HEAD: only method to verify if /webauthn/data is active. 200 if enrichment flow is available (finalize "after"), 404 if not (e.g. "immediate").
 * - POST: receive data from the application (CorePass) for verification. Ed448 signature, requireEmail/requireO18y/requireO21y/requireKyc and coreId; on failure an unfinished registration is deleted (user, passkeys, sessions), a registered account is left as it is. On success store enrichment, update user email and name, passkey name.
 */

import { validateWalletAddress } from 'blockchain-wallet-validator';
import { createAuthEndpoint, APIError } from 'better-auth/api';
import { z } from 'zod';
import { canonicalizeJSON, buildSignatureInput } from './utils/canonical.js';
import {
	parseEd448Signature,
	parseEd448PublicKey,
	publicKeyFromCoreIdLongForm,
	verifyEd448
} from './utils/ed448.js';
import { assertPublicKeyOwnsCoreId } from './utils/core-id.js';
import { isValidEmail, isRealUserEmail } from './utils/email.js';
import type {
	CorePassEnrichedLifecycleArgs,
	CorePassPluginOptions,
	EnrichmentBody,
	EnrichmentUserData
} from './types.js';

/** UUID v4 as 32 hex chars (no hyphens). */
const enrichmentBodySchema = z.object({
	coreId: z.string(),
	credentialId: z.string(),
	timestamp: z.number(),
	userData: z
		.object({
			email: z.string().optional(),
			o18y: z.union([z.boolean(), z.number()]).optional(),
			o21y: z.union([z.boolean(), z.number()]).optional(),
			kyc: z.union([z.boolean(), z.number()]).optional(),
			kycDoc: z.string().optional(),
			dataExp: z.number().optional(),
			backedUp: z.boolean().optional()
		})
		.optional()
});

const DEFAULT_ENRICHMENT_PATH = '/webauthn/data';
const DEFAULT_TIMESTAMP_WINDOW_MS = 600_000;

const DEFAULT_ALGORITHM = 'ed448';
const ALLOWED_ALGORITHMS = new Set(['ed448']);

/** For POST /webauthn/data only: resolve algorithm from request X-Algorithm; if missing or not in allowed list, use ed448. */
function getAlgorithmFromRequest(headers: Headers): string {
	const raw = headers.get('X-Algorithm')?.trim();
	if (!raw) return DEFAULT_ALGORITHM;
	const lower = raw.toLowerCase();
	return ALLOWED_ALGORITHMS.has(lower) ? lower : DEFAULT_ALGORITHM;
}

function toBool(v: boolean | number | undefined): boolean {
	if (v === true || v === 1) return true;
	if (v === false || v === 0) return false;
	return false;
}

/** Format Core ID as display name: first 4 chars (uppercase), "…", last 4 chars (uppercase). */
function coreIdToDisplayName(coreId: string): string {
	const s = coreId.trim();
	const first4 = s.slice(0, 4).toUpperCase();
	const last4 = s.slice(-4).toUpperCase();
	return `${first4}…${last4}`;
}

export class EnrichmentProfileWriteError extends Error {
	readonly cause: unknown;

	constructor(cause: unknown) {
		super('CorePass profile write failed.');
		this.name = 'EnrichmentProfileWriteError';
		this.cause = cause;
	}
}

export async function runAfterEnrichmentProfileWrite(
	options: CorePassPluginOptions,
	args: CorePassEnrichedLifecycleArgs,
	writeProfile: () => Promise<void> | void
): Promise<void> {
	try {
		await writeProfile();
	} catch (err) {
		throw new EnrichmentProfileWriteError(err);
	}
	await options.onEnriched?.(args);
}

/** HEAD /webauthn/data: 200 if enrichment flow is available (finalize "after"), 404 if immediate. */
export function createHeadEnrichmentEndpoint(options: CorePassPluginOptions) {
	const finalize = options.finalize ?? 'after';
	return createAuthEndpoint(
		DEFAULT_ENRICHMENT_PATH,
		{
			method: 'HEAD',
			metadata: {
				openapi: {
					description: 'Check if CorePass enrichment endpoint is available (200 = yes, 404 = no)'
				}
			}
		},
		async (ctx) => {
			if (finalize === 'after') {
				return new Response(null, { status: 200 });
			}
			return new Response(null, { status: 404 });
		}
	);
}

export function createEnrichmentEndpoint(options: CorePassPluginOptions) {
	const signaturePath = options.signaturePath ?? DEFAULT_ENRICHMENT_PATH;
	const timestampWindowMs = options.timestampWindowMs ?? DEFAULT_TIMESTAMP_WINDOW_MS;

	return createAuthEndpoint(
		DEFAULT_ENRICHMENT_PATH,
		{
			method: 'POST',
			body: enrichmentBodySchema,
			metadata: {
				openapi: {
					description: 'CorePass enrichment: signed payload to attach identity and profile to a passkey registration'
				}
			}
		},
		async (ctx) => {
			const body = ctx.body as EnrichmentBody;
			const { coreId, credentialId, timestamp, userData } = body;
			if (!coreId || !credentialId || typeof timestamp !== 'number') {
				throw new APIError('BAD_REQUEST', { message: 'coreId, credentialId, and timestamp are required.' });
			}

			const nowUs = Date.now() * 1000;
			if (Math.abs(timestamp - nowUs) > timestampWindowMs * 1000) {
				throw new APIError('BAD_REQUEST', { message: 'timestamp out of window.' });
			}

			const signatureRaw = ctx.headers?.get('X-Signature');
			if (!signatureRaw) {
				throw new APIError('UNAUTHORIZED', { message: 'X-Signature header required.' });
			}
			const signatureBytes = parseEd448Signature(signatureRaw);
			if (!signatureBytes || signatureBytes.length !== 114) {
				throw new APIError('BAD_REQUEST', { message: 'Invalid X-Signature.' });
			}

			let publicKeyBytes: Uint8Array | null = parseEd448PublicKey(ctx.headers?.get('X-Public-Key') ?? '');
			if (!publicKeyBytes) {
				publicKeyBytes = publicKeyFromCoreIdLongForm(coreId);
			}
			if (!publicKeyBytes) {
				throw new APIError('BAD_REQUEST', {
					message: 'Provide long-form Core ID (BBAN 114 hex) or X-Public-Key header.'
				});
			}

			const canonicalBody = canonicalizeJSON({
				coreId,
				credentialId,
				timestamp,
				userData: userData ?? {}
			});
			const signatureInput = buildSignatureInput('POST', signaturePath, canonicalBody);
			const messageBytes = new TextEncoder().encode(signatureInput);
			const valid = await verifyEd448({
				publicKeyBytes,
				messageBytes,
				signatureBytes
			});
			if (!valid) {
				throw new APIError('UNAUTHORIZED', { message: 'Signature verification failed.' });
			}

			// The signature proves only that the caller holds the key it sent. Bind that key to the
			// claimed Core ID before anything changes, or anyone could sign with their own key and
			// claim someone else's Core ID.
			assertPublicKeyOwnsCoreId({
				coreId,
				publicKey: publicKeyBytes,
				mode: options.publicKeyMismatch,
				route: 'enrichment',
				logger: ctx.context.logger,
				reject: () => {
					throw new APIError('UNAUTHORIZED', {
						message: 'The signing key does not belong to this Core ID.',
						code: 'PUBLIC_KEY_MISMATCH'
					});
				}
			});

			const adapter = ctx.context.adapter as Adapter;
			let passkey = await adapter.findOne({
				model: 'passkey',
				where: [{ field: 'credentialID', value: credentialId }]
			});
			// Retry: CorePass may send enrichment before the WebAuthn ceremony
			// has committed the passkey to the database (race condition).
			if (!passkey) {
				for (let attempt = 0; attempt < 5; attempt++) {
					await new Promise((r) => setTimeout(r, 1000));
					passkey = await adapter.findOne({
						model: 'passkey',
						where: [{ field: 'credentialID', value: credentialId }]
					});
					if (passkey) break;
				}
			}
			if (!passkey) {
				throw new APIError('NOT_FOUND', { message: 'Passkey not found for this credential.' });
			}
			const userId = (passkey as { userId: string }).userId;

			// A credential id is no secret, so it must not give power over the account behind it:
			// once a Core ID is bound, only that Core ID may update the profile, and no refused
			// request may delete anything.
			const boundProfile = (await adapter.findOne({
				model: 'corepass_profile',
				where: [{ field: 'userId', value: userId }]
			})) as { coreId: string } | null;
			if (boundProfile && boundProfile.coreId.trim().toLowerCase() !== coreId.trim().toLowerCase()) {
				throw new APIError('CONFLICT' as 'BAD_REQUEST', {
					message: 'This passkey belongs to another Core ID.',
					code: 'PASSKEY_ALREADY_BOUND'
				});
			}

			const data = (userData ?? {}) as EnrichmentUserData;
			/** Refuses the request. An unfinished registration is cleaned up first, so it can be started again. */
			const failAndClean = async (err: APIError) => {
				if (boundProfile) throw err;
				const internal = ctx.context.internalAdapter as unknown as { deleteUser: (id: string) => Promise<unknown>; deleteUserSessions: (userId: string) => Promise<unknown> };
				try {
					await internal.deleteUserSessions(userId);
					// Delete passkeys explicitly in case deleteUser doesn't cascade
					await adapter.delete({
						model: 'passkey',
						where: [{ field: 'userId', value: userId }]
					}).catch(() => {});
					await internal.deleteUser(userId);
				} catch (e) {
					ctx.context.logger?.error?.('Failed to clean account after enrichment validation failure', e);
				}
				throw err;
			};

			if (!coreId?.trim()) {
				await failAndClean(new APIError('BAD_REQUEST', { message: 'Core ID is required.' }));
			}
			if (options.requireO18y && !toBool(data.o18y)) {
				await failAndClean(new APIError('BAD_REQUEST', { message: 'You must be at least 18.' }));
			}
			if (options.requireO21y && !toBool(data.o21y)) {
				await failAndClean(new APIError('BAD_REQUEST', { message: 'You must be at least 21.' }));
			}
			if (options.requireKyc && !toBool(data.kyc)) {
				await failAndClean(new APIError('BAD_REQUEST', { message: 'You need to be KYCed to register.' }));
			}
			if (options.requireEmail) {
				const enrichmentEmail = typeof data.email === 'string' ? data.email.trim() : '';
				if (!isValidEmail(enrichmentEmail)) {
					await failAndClean(new APIError('BAD_REQUEST', { message: 'Valid email required.' }));
				}
			}
			if (options.allowOnlyBackedUp && !toBool(data.backedUp)) {
				await failAndClean(new APIError('BAD_REQUEST', {
					message: 'Back up CorePass passphrase first.',
					code: 'BACKED_UP_REQUIRED'
				}));
			}

			const coreIdTrimmed = coreId.trim();
			const rawAllow = options.allowNetwork;
			const allowedNetworks = ((): Set<'mainnet' | 'testnet' | 'enterprise'> => {
				if (rawAllow === true) return new Set(['mainnet']);
				if (rawAllow === false) return new Set(['testnet']);
				if (Array.isArray(rawAllow) && rawAllow.length > 0) return new Set(rawAllow);
				return new Set(['mainnet', 'enterprise']);
			})();
			// Lower case: the validator recognises only lower-case prefixes, so `AB…` would pass as mainnet.
			const coreValidation = validateWalletAddress(coreIdTrimmed.toLowerCase(), {
				network: ['xcb'],
				testnet: true
			});
			if (!coreValidation.isValid) {
				await failAndClean(new APIError('BAD_REQUEST', {
					message: 'Valid Core ID required.',
					code: 'CORE_ID_INVALID'
				}));
			}
			const meta = coreValidation.metadata as { isTestnet?: boolean; isEnterprise?: boolean } | undefined;
			const isTestnet = meta?.isTestnet === true;
			const isEnterprise = meta?.isEnterprise === true;
			const network: 'mainnet' | 'testnet' | 'enterprise' = isTestnet ? 'testnet' : isEnterprise ? 'enterprise' : 'mainnet';
			if (!allowedNetworks.has(network)) {
				await failAndClean(new APIError('BAD_REQUEST', {
					message: `Must use Core ${[...allowedNetworks].join(' or ')}.`,
					code: 'CORE_ID_NETWORK_NOT_ALLOWED'
				}));
			}

			const coreIdUpper = coreIdTrimmed.toUpperCase();
			const rawEnrichmentEmail = typeof data.email === 'string' ? data.email.trim() : '';
			const enrichmentEmailValue = isValidEmail(rawEnrichmentEmail) ? rawEnrichmentEmail : null;
			const dataExpRaw = typeof data.dataExp === 'number' ? data.dataExp : null;
			const providedTill =
				dataExpRaw != null ? Math.floor(dataExpRaw / 1000) : null;

			const updatedPasskey = await adapter.update({
				model: 'passkey',
				where: [{ field: 'id', value: (passkey as { id: string }).id }],
				update: { name: coreIdUpper }
			});

			const userBefore = (await adapter.findOne({
				model: 'user',
				where: [{ field: 'id', value: userId }]
			})) as { email?: string | null } | null;
			const rawRegistrationEmail = userBefore?.email?.trim() || null;
			// Ignore the anonymous plugin's placeholder (e.g. `<id>@anonymous.placeholder.invalid`): it was not user-supplied.
			const registrationEmail = isRealUserEmail(rawRegistrationEmail) ? rawRegistrationEmail : null;
			const effectiveEmail = enrichmentEmailValue ?? registrationEmail;

			// Resolve Core ID ownership BEFORE writing user.email. `user.email` is UNIQUE, so if
			// the prior owner still holds this address the update below throws a raw constraint
			// error — CorePass saw a bare 500 ("unable to provide needed information"), the
			// clean CORE_ID_TAKEN never ran, and the half-registered user + passkey were left
			// orphaned. Reclaiming here also frees the address for the update.
			// This coreId may already be linked to a DIFFERENT user. Two cases:
			//  1. The prior binding is an ORPHAN from an incomplete registration — its user
			//     still carries the anonymous plugin's placeholder email (never enriched with
			//     a real email). Because THIS enrichment is Ed448-signed by the coreId's owner,
			//     ownership is cryptographically proven, so it is safe to reclaim the coreId:
			//     delete the orphan and let this registration bind it. This self-heals users
			//     whose first attempt half-completed (profile written, email never set).
			//  2. The prior binding is a REAL account (genuine, user-supplied email). That is a
			//     legitimate existing account — do NOT silently take it over here; return 409 so
			//     CorePass surfaces the explicit Restore flow (which revokes old devices on intent).
			// Case-insensitive, like restore: a hand-written (e.g. lowercase) row must not let a
			// second account bind the same Core ID. Uppercase, what enrichment writes, wins.
			let existingProfileByCoreId: unknown = null;
			for (const candidate of [coreIdUpper, coreIdTrimmed, coreIdTrimmed.toLowerCase()]) {
				existingProfileByCoreId = await adapter.findOne({
					model: 'corepass_profile',
					where: [{ field: 'coreId', value: candidate }]
				});
				if (existingProfileByCoreId) break;
			}
			if (existingProfileByCoreId) {
				const existingUserId = (existingProfileByCoreId as { userId: string }).userId;
				if (existingUserId !== userId) {
					const existingUser = (await adapter.findOne({
						model: 'user',
						where: [{ field: 'id', value: existingUserId }]
					})) as { email?: string | null } | null;
					const existingHasRealEmail = isRealUserEmail(existingUser?.email?.trim() || null);
					if (existingHasRealEmail) {
						await failAndClean(new APIError('CONFLICT' as 'BAD_REQUEST', {
							message: 'This Core ID is already linked to another account. Use restore flow to recover access.',
							code: 'CORE_ID_TAKEN'
						}));
					} else {
						// Reclaim the coreId from the orphaned prior registration. Logged at
						// `warn` (not info) so this account-deletion is visible at the default
						// log level without a host-app override.
						ctx.context.logger?.warn?.('[corepass enrichment] reclaiming coreId from orphaned account', {
							coreId: coreIdUpper,
							orphanUserId: existingUserId
						});
						const internalReclaim = ctx.context.internalAdapter as unknown as {
							deleteUser: (id: string) => Promise<unknown>;
							deleteUserSessions: (userId: string) => Promise<unknown>;
						};
						try {
							await internalReclaim.deleteUserSessions(existingUserId);
						} catch (e) {
							ctx.context.logger?.error?.('reclaim: failed to delete orphan sessions', e);
						}
						await adapter.delete({
							model: 'passkey',
							where: [{ field: 'userId', value: existingUserId }]
						}).catch(() => {});
						await adapter.delete({
							model: 'corepass_profile',
							where: [{ field: 'userId', value: existingUserId }]
						}).catch(() => {});
						try {
							await internalReclaim.deleteUser(existingUserId);
						} catch (e) {
							ctx.context.logger?.error?.('reclaim: failed to delete orphan user', e);
						}
					}
				}
			}


			const userUpdate: Record<string, unknown> = {
				name: coreIdToDisplayName(coreId)
			};
			if (enrichmentEmailValue) userUpdate.email = enrichmentEmailValue;
			let updatedUser: unknown;
			try {
				updatedUser = await adapter.update({
					model: 'user',
					where: [{ field: 'id', value: userId }],
					update: userUpdate
				});
			} catch (err) {
				// Almost always a UNIQUE violation on user.email: the address belongs to an
				// account this enrichment did not resolve above. Fail cleanly so CorePass gets
				// an actionable code instead of a 500, and so no orphan row survives.
				ctx.context.logger?.error?.('[corepass enrichment] failed to update user', err);
				await failAndClean(new APIError('CONFLICT' as 'BAD_REQUEST', {
					message: 'This email is already linked to another account. Use restore flow to recover access.',
					code: 'EMAIL_TAKEN'
				}));
			}

			if (options.requireAtLeastOneEmail && !isValidEmail(effectiveEmail)) {
				await failAndClean(new APIError('BAD_REQUEST', {
					message: 'Registration requires a valid email address.'
				}));
			}

			const profileUpdate = {
				userId,
				coreId: coreIdUpper,
				o18y: toBool(data.o18y) ? 1 : 0,
				o21y: toBool(data.o21y) ? 1 : 0,
				kyc: toBool(data.kyc) ? 1 : 0,
				kycDoc: data.kycDoc ?? null,
				backedUp: toBool(data.backedUp) ? 1 : 0,
				providedTill
			};

			try {
				await runAfterEnrichmentProfileWrite(
					options,
					{
						userId,
						coreId: coreIdUpper,
						profile: profileUpdate,
						user: updatedUser ?? userBefore,
						passkey: updatedPasskey ?? passkey,
						ctx
					},
					() => upsertCorePassProfile(ctx, profileUpdate)
				);
			} catch (err) {
				if (!(err instanceof EnrichmentProfileWriteError)) {
					throw err;
				}
				const apiErr =
					err.cause instanceof APIError
						? err.cause
						: new APIError('CONFLICT' as 'BAD_REQUEST', {
								message: 'This Core ID is already linked to another account. Use restore flow to recover access.',
								code: 'CORE_ID_TAKEN'
							});
				await failAndClean(apiErr);
			}

			const algorithm = getAlgorithmFromRequest(ctx.headers ?? new Headers());
			return ctx.json(
				{ ok: true },
				{ status: 200, headers: { 'X-Algorithm': algorithm } }
			);
		}
	);
}

type Adapter = {
	findOne: (arg: { model: string; where: { field: string; value: unknown }[] }) => Promise<unknown>;
	update: (arg: {
		model: string;
		where: { field: string; value: unknown }[];
		update: Record<string, unknown>;
	}) => Promise<unknown>;
	create: (arg: { model: string; data: Record<string, unknown> }) => Promise<unknown>;
	delete: (arg: { model: string; where: { field: string; value: unknown }[] }) => Promise<void>;
};

async function upsertCorePassProfile(
	ctx: { context: { adapter: unknown } },
	profile: {
		userId: string;
		coreId: string;
		o18y: number;
		o21y: number;
		kyc: number;
		kycDoc: string | null;
		backedUp: number;
		providedTill: number | null;
	}
): Promise<void> {
	const adapter = ctx.context.adapter as Adapter;
	const existingByUser = await adapter.findOne({
		model: 'corepass_profile',
		where: [{ field: 'userId', value: profile.userId }]
	});
	if (existingByUser) {
		await adapter.update({
			model: 'corepass_profile',
			where: [{ field: 'userId', value: profile.userId }],
			update: {
				coreId: profile.coreId,
				o18y: profile.o18y,
				o21y: profile.o21y,
				kyc: profile.kyc,
				kycDoc: profile.kycDoc,
				backedUp: profile.backedUp,
				providedTill: profile.providedTill
			}
		});
	} else {
		await adapter.create({
			model: 'corepass_profile',
			data: { ...profile } as unknown as Record<string, unknown>
		});
	}
}
