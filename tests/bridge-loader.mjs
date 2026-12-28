import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import {
	assertSignerKeyCustody,
	checkOptInStatus,
	clearAuth,
	configurePublicApi,
	createAuthClient,
	DEFAULT_PROXY_DID,
	getChatDataGeneration,
	getCiphersuiteName,
	getProfiles,
	getWasm,
	openMlsClient,
	ping,
	resetWasmModule,
	searchUsers,
	setAuth,
	setWasmImporter,
	submitPreparedCleanChatRequest,
} from '../ts/bridge.ts';

afterEach(() => {
	setWasmImporter(undefined);
	resetWasmModule();
});

describe('getWasm() lazy loader and rejection recovery', () => {
	it('clears cached promise on rejected dynamic import and retries on next call', async () => {
		let attempts = 0;
		let initCalls = 0;
		const fakeMod = {
			default: async () => {
				initCalls += 1;
			},
			catbird_mls_ping: () => 'catbird-mls-web ready',
		};

		setWasmImporter(async () => {
			attempts += 1;
			if (attempts === 1) {
				throw new Error('simulated transient network error');
			}
			return fakeMod;
		});

		await assert.rejects(() => getWasm(), /simulated transient network error/);
		assert.equal(attempts, 1);
		assert.equal(initCalls, 0);

		const loaded = await getWasm();
		assert.equal(loaded, fakeMod);
		assert.equal(attempts, 2);
		assert.equal(initCalls, 1);

		// Subsequent call reuses cached resolved promise.
		const cached = await getWasm();
		assert.equal(cached, fakeMod);
		assert.equal(attempts, 2);
		assert.equal(initCalls, 1);
	});

	it('clears cached promise if mod.default() rejects and retries cleanly', async () => {
		let initAttempts = 0;
		const fakeMod = {
			default: async () => {
				initAttempts += 1;
				if (initAttempts === 1) {
					throw new Error('wasm instantiate failed');
				}
			},
			catbird_mls_ping: () => 'catbird-mls-web ready',
		};

		setWasmImporter(async () => fakeMod);

		await assert.rejects(() => getWasm(), /wasm instantiate failed/);
		assert.equal(initAttempts, 1);

		const loaded = await getWasm();
		assert.equal(loaded, fakeMod);
		assert.equal(initAttempts, 2);
	});
});

describe('default WASM export wrappers', () => {
	it('delegates diagnostics, public API config, auth, and opt-in helpers to default exports', async () => {
		const calls = [];
		const fakeMod = {
			default: async () => {},
			catbird_mls_ping: () => 'catbird-mls-web ready',
			catbird_mls_chat_data_generation: () => '2026-12-pq0010',
			catbird_mls_ciphersuite_name: () => 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519',
			catbird_mls_configure_public_api: (baseUrl, proxyDid) => {
				calls.push(['configure_public_api', baseUrl, proxyDid]);
			},
			catbird_mls_set_auth: (did, token) => {
				calls.push(['set_auth', did, token]);
			},
			catbird_mls_clear_auth: () => {
				calls.push(['clear_auth']);
			},
			catbird_mls_get_profiles: async (dids) => dids.map((did) => ({ did, handle: `${did}.bsky.social` })),
			catbird_mls_search_users: async (q) => [{ did: 'did:plc:alice', handle: `${q}.bsky.social` }],
			catbird_mls_check_opt_in_status: async (dids) =>
				dids.map((did) => ({ did, optedIn: did === 'did:plc:alice' })),
		};
		setWasmImporter(async () => fakeMod);

		assert.equal(await ping(), 'catbird-mls-web ready');
		assert.equal(await getChatDataGeneration(), '2026-12-pq0010');
		assert.equal(await getCiphersuiteName(), 'MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519');

		await configurePublicApi({ baseUrl: 'https://chat.catbird.blue' });
		await setAuth('did:plc:alice', 'tok-123', {
			baseUrl: 'https://chat.catbird.blue',
			proxyDid: DEFAULT_PROXY_DID,
		});
		const optIn = await checkOptInStatus(['did:plc:alice', 'did:plc:bob']);
		assert.deepEqual(optIn, [
			{ did: 'did:plc:alice', optedIn: true },
			{ did: 'did:plc:bob', optedIn: false },
		]);
		const profiles = await getProfiles(['did:plc:alice']);
		assert.equal(profiles.length, 1);
		const users = await searchUsers('alice');
		assert.equal(users.length, 1);
		await clearAuth();

		assert.deepEqual(calls, [
			['configure_public_api', 'https://chat.catbird.blue', null],
			['configure_public_api', 'https://chat.catbird.blue', DEFAULT_PROXY_DID],
			['set_auth', 'did:plc:alice', 'tok-123'],
			['clear_auth'],
		]);
	});

	it('wraps WasmMlsClient.openAsync and WasmAuthClient cleanly', async () => {
		const mlsCalls = [];
		const fakeRawAuth = {
			startLogin: async (id) => `https://auth.example/${id}`,
			restoreSession: async () => null,
			checkOptInStatus: async (_did, _ds, _ep, dids) => dids.map((did) => ({ did, optedIn: true })),
			free: () => {},
		};
		const fakeRawClient = {
			accountDid: () => 'did:plc:alice',
			bindPetrelAuth: (auth) => mlsCalls.push(['bindPetrelAuth', auth]),
			clearPetrelAuth: () => mlsCalls.push(['clearPetrelAuth']),
			listConversationsDetailed: (before, limit) => {
				mlsCalls.push(['listConversationsDetailed', before, limit]);
				return [];
			},
			sync: async () => 3,
			close: () => mlsCalls.push(['close']),
			free: () => mlsCalls.push(['free']),
		};
		class FakeAuthClient {
			constructor() {
				return fakeRawAuth;
			}
		}
		const fakeMod = {
			default: async () => {},
			WasmAuthClient: FakeAuthClient,
			WasmMlsClient: {
				openAsync: async (...args) => {
					mlsCalls.push(['openAsync', ...args]);
					return fakeRawClient;
				},
			},
		};
		setWasmImporter(async () => fakeMod);

		const auth = await createAuthClient({
			secretDispatch: () => {},
			dpopKeyDispatch: () => {},
		});
		assert.equal(await auth.startLogin('alice.bsky.social'), 'https://auth.example/alice.bsky.social');
		assert.equal(await auth.restoreSession(), null);

		const client = await openMlsClient({
			accountDid: 'did:plc:alice',
			deviceId: '11111111-1111-4111-8111-111111111111',
			homeDsDid: 'did:web:chat.catbird.blue',
			homeDsEndpoint: 'https://chat.catbird.blue',
			pdsEndpoint: 'https://bsky.social',
			dbKeyHex: '00'.repeat(32),
		});
		assert.equal(client.accountDid(), 'did:plc:alice');
		client.bindPetrelAuth(auth);
		assert.deepEqual(client.listConversationsDetailed(null, 25), []);
		assert.equal(await client.sync(), 3);
		client.clearPetrelAuth();
		client.close();

		assert.equal(mlsCalls[0][0], 'openAsync');
		assert.equal(mlsCalls[1][0], 'bindPetrelAuth');
		assert.equal(mlsCalls[1][1], fakeRawAuth);
		assert.deepEqual(mlsCalls[2], ['listConversationsDetailed', null, 25]);
	});
});

describe('clean-chat request defaults and signer custody', () => {
	it('defaults proxyDid to DEFAULT_PROXY_DID in submitPreparedCleanChatRequest', async () => {
		let capturedInit = null;
		const origFetch = globalThis.fetch;
		globalThis.fetch = async (_url, init) => {
			capturedInit = init;
			return new Response('{"ok":true}', {
				status: 200,
				headers: { 'content-type': 'application/json' },
			});
		};
		try {
			const res = await submitPreparedCleanChatRequest(
				{ operation: 'getDevices', method: 'GET', path: '/xrpc/blue.catbird.chat.getDevices' },
				'bearer-tok',
			);
			assert.equal(res.status, 200);
			assert.equal(capturedInit.headers['atproto-proxy'], DEFAULT_PROXY_DID);
			assert.equal(DEFAULT_PROXY_DID, 'did:web:chat.catbird.blue#atproto_mls');
		} finally {
			globalThis.fetch = origFetch;
		}
	});

	it('rejects plain-object spoofed keys in assertSignerKeyCustody', () => {
		assert.throws(
			() =>
				assertSignerKeyCustody({
					type: 'private',
					extractable: false,
					algorithm: { name: 'Ed25519' },
					usages: ['sign'],
				}),
			/CryptoKey/,
		);
		assert.throws(() => assertSignerKeyCustody(null), /CryptoKey/);
	});

	it('rejects extractable keys in assertSignerKeyCustody', async () => {
		const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
		assert.throws(() => assertSignerKeyCustody(pair.privateKey), /non-extractable/);
	});

	it('accepts a real non-extractable Ed25519 private CryptoKey and rejects its public key', async () => {
		const pair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
		assert.doesNotThrow(() => assertSignerKeyCustody(pair.privateKey));
		assert.throws(() => assertSignerKeyCustody(pair.publicKey), /private CryptoKey/);
	});
});
