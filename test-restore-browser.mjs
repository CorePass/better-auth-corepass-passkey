/**
 * Only the browser that started a restore may finish it. The restoreId is in the QR code, so
 * knowing it proves nothing; a signed cookie set by /init does.
 */
import { betterAuth } from 'better-auth';
import { anonymous } from 'better-auth/plugins';
import { passkey } from '@better-auth/passkey';
import { memoryAdapter } from 'better-auth/adapters/memory';
import { corepassPasskey } from './dist/index.js';
import { newCorePassKey, signedHeaders } from './test-keys.mjs';

let failed = 0;
const ok = (c, n) => { console.log(c ? '\x1b[32m✓\x1b[0m' : '\x1b[31m✗\x1b[0m', n); if (!c) failed++; };

const KEY = newCorePassKey();
const DAY = 24 * 3600_000;

async function build(baseURL = 'http://localhost') {
	const db = { user: [], account: [], session: [], verification: [], passkey: [], corepass_profile: [], restore_challenge: [] };
	const auth = betterAuth({
		baseURL, basePath: '/auth', secret: 'x'.repeat(40),
		database: memoryAdapter(db), emailAndPassword: { enabled: false },
		plugins: [
			anonymous(),
			passkey({ origin: baseURL, rpID: 'localhost', rpName: 'Wall Money' }),
			corepassPasskey({ finalize: 'after' })
		]
	});
	const ctx = await auth.$context;
	const user = await ctx.internalAdapter.createUser({
		email: 'owner@wall.money', emailVerified: false, isAnonymous: true, name: 'owner', createdAt: new Date(), updatedAt: new Date()
	});
	await ctx.adapter.create({ model: 'corepass_profile', data: {
		userId: user.id, coreId: KEY.coreId, o18y: 1, o21y: 1, kyc: 1, kycDoc: null, backedUp: 0, providedTill: null
	}});
	const post = async (path, body, headers = {}) => {
		const res = await auth.handler(new Request(`${baseURL}/auth${path}`, {
			method: 'POST', headers: { 'Content-Type': 'application/json', Origin: baseURL, ...headers }, body: JSON.stringify(body)
		}));
		return { status: res.status, body: await res.json().catch(() => ({})), cookies: res.headers.getSetCookie() };
	};
	const start = async () => {
		const r = await post('/webauthn/restore/init', {});
		return { restoreId: r.body.restoreId, setCookie: r.cookies.find((c) => c.includes('corepass_restore')) ?? '' };
	};
	const approve = (restoreId) => {
		const payload = { coreId: KEY.coreId, restoreId, timestamp: Date.now() * 1000 };
		return post('/webauthn/restore', payload, signedHeaders(KEY, '/webauthn/restore', JSON.stringify(payload)));
	};
	const complete = (restoreId, cookie) => post('/webauthn/restore/complete', { restoreId }, cookie ? { Cookie: cookie } : {});
	return { db, user, start, approve, complete };
}

const pair = (setCookie) => setCookie.split(';')[0];
const sessionCookie = (r) => r.cookies.some((c) => c.includes('session_token=') && !c.includes('session_token=;'));
const sessions = (db, user) => db.session.filter((s) => s.userId === user.id);

console.log('\n── the cookie ──');
{
	const { start } = await build();
	const { restoreId, setCookie } = await start();
	ok(setCookie.includes(`corepass_restore_${restoreId}=`), 'init sets one for this restore');
	ok(/HttpOnly/i.test(setCookie) && /SameSite=Lax/i.test(setCookie) && /Path=\/(;|$)/i.test(setCookie) && /Max-Age=300/i.test(setCookie), `HttpOnly, SameSite=Lax, Path=/, five minutes (${setCookie.replace(/=[^;]+/, '=…')})`);
	const secure = await (await build('https://localhost')).start();
	ok(/Secure/i.test(secure.setCookie) && secure.setCookie.startsWith('__Secure-'), 'and Secure on https');
}

console.log('\n── somebody who knows the restoreId ──');
{
	const { db, user, start, approve, complete } = await build();
	const mine = await start();
	ok((await complete(mine.restoreId)).status === 403, 'cannot poll from another browser');
	await approve(mine.restoreId);
	const other = await start();
	const forged = `${pair(mine.setCookie).split('=')[0]}=${pair(other.setCookie).split('=').slice(1).join('=')}`;
	for (const [name, cookie] of [['no cookie', ''], ['the cookie of another restore', pair(other.setCookie)], ["another restore's value under this name", forged], ['an unsigned cookie', `${pair(mine.setCookie).split('=')[0]}=${mine.restoreId}`]]) {
		const r = await complete(mine.restoreId, cookie);
		ok(r.status === 403 && r.body.code === 'RESTORE_OTHER_BROWSER', `${name}: 403 RESTORE_OTHER_BROWSER (got ${r.status} ${r.body.code})`);
		ok(!sessionCookie(r) && sessions(db, user).length === 0, `${name}: no session`);
	}
	ok(db.restore_challenge.find((c) => c.id === mine.restoreId).status === 'verified', 'and the restore is still there for the browser that started it');
	const r = await complete(mine.restoreId, pair(mine.setCookie));
	ok(r.status === 200 && r.body.status === 'completed' && sessionCookie(r), `which finishes it (got ${r.status} ${r.body.status})`);
	ok(r.cookies.some((c) => c.startsWith(`${pair(mine.setCookie).split('=')[0]}=;`) && /Max-Age=0/i.test(c)), 'and loses the cookie');
}

console.log('\n── two tabs of one browser ──');
{
	const { start, approve, complete } = await build();
	const first = await start();
	const second = await start();
	const jar = `${pair(first.setCookie)}; ${pair(second.setCookie)}`;
	ok((await complete(first.restoreId, jar)).body.status === 'pending', 'the first tab still polls');
	await approve(first.restoreId);
	ok((await complete(first.restoreId, jar)).body.status === 'completed', 'and finishes its own restore');
	ok((await complete(second.restoreId, jar)).body.status === 'pending', 'the second one is not affected');
}

console.log('\n── the session after a restore ──');
{
	const { db, user, start, approve, complete } = await build();
	const { restoreId, setCookie } = await start();
	await approve(restoreId);
	await complete(restoreId, pair(setCookie));
	const [session] = sessions(db, user);
	const days = session ? (new Date(session.expiresAt).getTime() - Date.now()) / DAY : 0;
	ok(days > 6.9, `lasts as long as any other (${days.toFixed(1)} days, not one)`);
}

console.log(`\n${failed === 0 ? '\x1b[32mall passed\x1b[0m' : `\x1b[31m${failed} failed\x1b[0m`}`);
process.exit(failed === 0 ? 0 : 1);
