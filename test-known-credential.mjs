/**
 * A credential id is no secret: it must not give power over the account behind it.
 * Once a Core ID is bound to a passkey's account, nobody else may rebind it, and a refused
 * request may not delete it. Also: the network gate must not depend on letter case.
 *
 * These drive the REAL endpoint with genuine signatures.
 */
import { betterAuth } from 'better-auth';
import { anonymous } from 'better-auth/plugins';
import { passkey } from '@better-auth/passkey';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { corepassPasskey } from './dist/index.js';
import { newCorePassKey, signedHeaders } from './test-keys.mjs';

let failed = 0;
const ok = (c, n) => { console.log(c ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗\x1b[0m', n); if (!c) failed++; };

const AAGUID = '636f7265-7061-7373-6964-656e74697479';

function build(opts = {}) {
	const db = { user: [], account: [], session: [], verification: [], passkey: [], corepass_profile: [], restore_challenge: [] };
	const auth = betterAuth({
		baseURL: 'http://localhost', basePath: '/auth', secret: 'x'.repeat(40),
		database: memoryAdapter(db), emailAndPassword: { enabled: false },
		plugins: [
			anonymous(),
			passkey({ origin: 'http://localhost', rpID: 'localhost', rpName: 'Wall Money' }),
			corepassPasskey({ finalize: 'after', allowedAaguids: [AAGUID], requireAtLeastOneEmail: true, ...opts })
		]
	});
	return { auth, db };
}

async function newUser(auth, credentialID, email) {
	const ctx = await auth.$context;
	const user = await ctx.internalAdapter.createUser({
		email, emailVerified: false, isAnonymous: true, name: 'Anonymous', createdAt: new Date(), updatedAt: new Date()
	});
	await ctx.adapter.create({ model: 'passkey', data: {
		userId: user.id, credentialID, publicKey: 'pk', counter: 0, deviceType: 'multiDevice',
		backedUp: true, transports: 'internal', aaguid: AAGUID, createdAt: new Date(), name: 'Wall Money'
	}});
	await ctx.internalAdapter.createSession(user.id);
	return user;
}

async function registered(auth, credentialID, email, coreId) {
	const user = await newUser(auth, credentialID, email);
	const ctx = await auth.$context;
	await ctx.adapter.create({ model: 'corepass_profile', data: {
		userId: user.id, coreId, o18y: 1, o21y: 0, kyc: 0, kycDoc: null, backedUp: 0, providedTill: null
	}});
	return user;
}

async function enrich(auth, key, coreId, credentialId, userData = {}) {
	const payload = { coreId, credentialId, timestamp: Date.now() * 1000, userData };
	const canonical = JSON.stringify({
		coreId, credentialId, timestamp: payload.timestamp,
		userData: Object.fromEntries(Object.entries(userData).sort(([a], [b]) => (a < b ? -1 : 1)))
	});
	const res = await auth.handler(new Request('http://localhost/auth/webauthn/data', {
		method: 'POST', headers: signedHeaders(key, '/webauthn/data', canonical), body: JSON.stringify(payload)
	}));
	return { status: res.status, body: await res.json().catch(() => ({})) };
}

const rowsOf = (db, user) => ({
	user: db.user.some((u) => u.id === user.id),
	passkeys: db.passkey.filter((p) => p.userId === user.id).length,
	sessions: db.session.filter((s) => s.userId === user.id).length,
	profiles: db.corepass_profile.filter((p) => p.userId === user.id)
});
const intact = (db, user, coreId) => {
	const r = rowsOf(db, user);
	return r.user && r.passkeys === 1 && r.sessions === 1 && r.profiles.length === 1 && r.profiles[0].coreId === coreId;
};
const gone = (db, user) => {
	const r = rowsOf(db, user);
	return !r.user && r.passkeys === 0 && r.sessions === 0;
};

const owner = newCorePassKey();
const stranger = newCorePassKey();
const devin = newCorePassKey('ab');

console.log('\n── a registered account and somebody who knows its credential id ──');
for (const [name, key] of [['another mainnet Core ID', stranger], ['a Core ID of another network', devin]]) {
	const { auth, db } = build({ allowNetwork: ['mainnet'] });
	const user = await registered(auth, 'cred', 'owner@wall.money', owner.coreId);
	const r = await enrich(auth, key, key.coreId, 'cred', { email: 'stranger@example.com', o18y: true });
	ok(r.status === 409 && r.body.code === 'PASSKEY_ALREADY_BOUND', `${name}: refused with 409 PASSKEY_ALREADY_BOUND (got ${r.status} ${r.body.code})`);
	ok(intact(db, user, owner.coreId), `${name}: user, passkey, session and Core ID are untouched`);
	ok(db.user.find((u) => u.id === user.id)?.email === 'owner@wall.money', `${name}: the e-mail is untouched`);
}

console.log("\n── the owner's own refused request deletes nothing ──");
{
	const { auth, db } = build({ requireO21y: true });
	const user = await registered(auth, 'cred', 'owner@wall.money', owner.coreId);
	const r = await enrich(auth, owner, owner.coreId, 'cred', { o21y: false });
	ok(r.status === 400, `a missing requirement is refused (got ${r.status})`);
	ok(intact(db, user, owner.coreId), 'and the account stays');
}
{
	const { auth, db } = build();
	const user = await registered(auth, 'cred', 'owner@wall.money', owner.coreId);
	await registered(auth, 'other-cred', 'taken@wall.money', stranger.coreId);
	const real = (await auth.$context).adapter;
	const update = real.update;
	// The real database refuses the second account with one address; the memory adapter has no unique columns.
	real.update = (arg) => arg.model === 'user' && arg.update.email === 'taken@wall.money' ? Promise.reject(new Error('UNIQUE')) : update(arg);
	const r = await enrich(auth, owner, owner.coreId, 'cred', { email: 'taken@wall.money' });
	ok(r.body.code === 'EMAIL_TAKEN', `an e-mail of another account is refused (got ${r.status} ${r.body.code})`);
	ok(intact(db, user, owner.coreId), 'and the account stays');
}

console.log('\n── the owner can still update the profile, whatever the stored case ──');
for (const stored of [owner.coreId, owner.coreId.toLowerCase()]) {
	const { auth, db } = build();
	const user = await registered(auth, 'cred', 'owner@wall.money', stored);
	const r = await enrich(auth, owner, owner.coreId.toLowerCase(), 'cred', { o18y: true, o21y: true, kyc: true });
	ok(r.status === 200, `accepted (got ${r.status} ${r.body.code ?? ''})`);
	const [profile] = rowsOf(db, user).profiles;
	ok(profile.o21y === 1 && profile.kyc === 1 && profile.coreId === owner.coreId, 'and stored');
}

console.log('\n── an unfinished registration is still cleaned up ──');
{
	const { auth, db } = build({ requireO18y: true });
	const user = await newUser(auth, 'cred', 'new@wall.money');
	const r = await enrich(auth, owner, owner.coreId, 'cred', { o18y: false });
	ok(r.status === 400 && gone(db, user), `refused and removed, so it can start again (got ${r.status})`);
}

console.log('\n── the network gate does not depend on letter case ──');
for (const [name, id] of [['ab…', devin.coreId.toLowerCase()], ['AB…', devin.coreId], ['Ab…', `Ab${devin.coreId.slice(2)}`]]) {
	const { auth, db } = build({ allowNetwork: ['mainnet'] });
	const user = await newUser(auth, 'cred', 'new@wall.money');
	const r = await enrich(auth, devin, id, 'cred', { o18y: true });
	ok(r.status === 400 && r.body.code === 'CORE_ID_NETWORK_NOT_ALLOWED', `${name} is refused on mainnet (got ${r.status} ${r.body.code})`);
	ok(r.body.message === 'Must use Core mainnet.', `and the message names the allowed network (got "${r.body.message}")`);
	ok(db.corepass_profile.every((p) => p.userId !== user.id), 'and nothing is bound');

	const testnet = build({ allowNetwork: ['testnet'] });
	const other = await newUser(testnet.auth, 'cred', 'new@wall.money');
	const t = await enrich(testnet.auth, devin, id, 'cred', { o18y: true });
	ok(t.status === 200 && testnet.db.corepass_profile.some((p) => p.userId === other.id && p.coreId === devin.coreId), `${name} is accepted on Devin (got ${t.status} ${t.body.code ?? ''})`);
}
{
	const { auth } = build({ allowNetwork: ['testnet', 'enterprise'] });
	await newUser(auth, 'cred', 'new@wall.money');
	const r = await enrich(auth, owner, owner.coreId, 'cred', { o18y: true });
	ok(r.body.message === 'Must use Core testnet or enterprise.', `a mainnet Core ID on Devin is told which networks count (got "${r.body.message}")`);
}

console.log(`\n${failed === 0 ? '\x1b[32mall passed\x1b[0m' : `\x1b[31m${failed} failed\x1b[0m`}`);
process.exit(failed === 0 ? 0 : 1);
