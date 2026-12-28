import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
	avatarBytesToObjectUrl,
	MAX_PUBLIC_API_RESPONSE_BYTES,
	ping,
	setWasmLoaderForTests,
	submitPreparedCleanChatRequest
} from '../ts/bridge.ts';

const SAMPLE_PNG_B64 = Buffer.from([0x89, 0x50, 0x4e, 0x47]).toString('base64');

describe('avatarBytesToObjectUrl raster MIME allowlist (15dd3e63 / SOL 28e0c220)', () => {
	it('accepts static raster MIME types with ASCII case/space normalization and uses octet-stream for nullish', () => {
		const createdBlobs = [];
		const origCreateObjectURL = URL.createObjectURL;
		URL.createObjectURL = (blob) => {
			createdBlobs.push(blob);
			return `blob:test/${createdBlobs.length}`;
		};
		try {
			const cases = [
				['image/png', 'image/png'],
				['IMAGE/JPEG', 'image/jpeg'],
				['  Image/WebP  ', 'image/webp'],
				['image/gif', 'image/gif'],
				['image/avif', 'image/avif'],
				['image/heic', 'image/heic'],
				[null, 'application/octet-stream'],
				[undefined, 'application/octet-stream']
			];
			for (const [input, expectedType] of cases) {
				const url = avatarBytesToObjectUrl(SAMPLE_PNG_B64, input);
				assert.match(url, /^blob:test\/\d+$/);
				const blob = createdBlobs.at(-1);
				assert.equal(blob.type, expectedType);
			}
		} finally {
			URL.createObjectURL = origCreateObjectURL;
		}
	});

	it('rejects active, parameterized, empty, and control-character MIME types', () => {
		for (const bad of [
			'text/html',
			'image/svg+xml',
			'IMAGE/SVG+XML',
			'application/xhtml+xml',
			'application/javascript',
			'application/octet-stream',
			'image/png; charset=utf-8',
			'image/png\r\n',
			'image/png\0',
			'',
			'   '
		]) {
			assert.throws(
				() => avatarBytesToObjectUrl(SAMPLE_PNG_B64, bad),
				/Disallowed image MIME type/,
				`expected ${JSON.stringify(bad)} to throw`
			);
		}
	});
});

describe('getWasm lazy loader recovery', () => {
	it('resets cached promise on transient WASM init failure so a subsequent call succeeds', async () => {
		let attempts = 0;
		setWasmLoaderForTests(async () => {
			attempts += 1;
			if (attempts === 1) {
				throw new Error('transient network failure fetching .wasm');
			}
			return {
				default: async () => {},
				catbird_mls_ping: () => 'catbird-mls-web ready'
			};
		});
		try {
			await assert.rejects(() => ping(), /transient network failure/);
			assert.equal(await ping(), 'catbird-mls-web ready');
			assert.equal(await ping(), 'catbird-mls-web ready');
			assert.equal(attempts, 2, 'successful retry should cache module for subsequent calls');
		} finally {
			setWasmLoaderForTests(null);
		}
	});

	it('shares each initialization attempt with concurrent callers even when the first init rejects', async () => {
		let initializations = 0;
		setWasmLoaderForTests(async () => ({
			default: async () => {
				if (++initializations === 1) throw new Error('initialization failed');
			},
			catbird_mls_ping: () => 'ready'
		}));
		try {
			await Promise.all([
				assert.rejects(ping(), /initialization failed/),
				assert.rejects(ping(), /initialization failed/)
			]);
			assert.equal(initializations, 1);
			assert.deepEqual(await Promise.all([ping(), ping()]), ['ready', 'ready']);
			assert.equal(initializations, 2);
		} finally {
			setWasmLoaderForTests(null);
		}
	});

	it('normalizes trailing baseUrl slashes and rejects unsafe baseUrls and prepared paths', async () => {
		const origFetch = globalThis.fetch;
		const seenCalls = [];
		globalThis.fetch = async (url, init) => {
			seenCalls.push({ url: String(url), init });
			return new Response('{}', {
				status: 200,
				headers: { 'content-type': 'application/json' }
			});
		};
		try {
			const res = await submitPreparedCleanChatRequest(
				{ operation: 'getConversations', method: 'GET', path: '/xrpc/blue.catbird.chat.getConversations' },
				'tok-test',
				undefined,
				'https://api.catbird.blue///'
			);
			assert.equal(res.status, 200);
			assert.equal(seenCalls[0].url, 'https://api.catbird.blue/xrpc/blue.catbird.chat.getConversations');
			assert.equal(seenCalls[0].init.redirect, 'error');
			assert.equal(seenCalls[0].init.credentials, 'omit');

			for (const badBaseUrl of [
				'',
				'   ',
				'http://api.catbird.blue',
				'ftp://api.catbird.blue',
				'javascript:alert(1)',
				'https://user:pass@api.catbird.blue',
				'https://@api.catbird.blue',
				'https://api.catbird.blue?q=1',
				'https://api.catbird.blue#frag',
				'https://api.catbird.blue\\evil',
				'https://api.catbird.blue\r\n'
			]) {
				await assert.rejects(
					() =>
						submitPreparedCleanChatRequest(
							{ operation: 'getConversations', method: 'GET', path: '/xrpc/blue.catbird.chat.getConversations' },
							'tok-test',
							undefined,
							badBaseUrl
						),
					/baseUrl/
				);
			}

			for (const badPath of [
				'https://evil.example/xrpc/test',
				'//evil.example/xrpc/test',
				'/\\evil.example/xrpc/test',
				'/\\\\evil.example/xrpc/test',
				'xrpc/missing-leading-slash',
				'/api/not-xrpc',
				'/xrpc/../secret',
				'/xrpc/\tinvalid',
				'/xrpc/invalid\r\n',
				'/xrpc/invalid\0',
				'/xrpc/invalid\\path',
				undefined
			]) {
				await assert.rejects(
					() =>
						submitPreparedCleanChatRequest(
							{ operation: 'bad', method: 'GET', path: badPath },
							'tok-test'
						),
					/origin-relative path/
				);
			}
			assert.equal(seenCalls.length, 1, 'invalid baseUrls and paths must not reach fetch');
		} finally {
			globalThis.fetch = origFetch;
		}
	});

	it('rejects redirected responses and responses exceeding MAX_PUBLIC_API_RESPONSE_BYTES', async () => {
		const origFetch = globalThis.fetch;
		try {
			// 1. Redirected response (resp.redirected === true)
			globalThis.fetch = async () => {
				const r = new Response('{}', { status: 200 });
				Object.defineProperty(r, 'redirected', { value: true });
				return r;
			};
			await assert.rejects(
				() =>
					submitPreparedCleanChatRequest(
						{ operation: 'getDevices', method: 'GET', path: '/xrpc/blue.catbird.chat.getDevices' },
						'tok-test'
					),
				/redirected/
			);

			// 2. Oversized Content-Length header
			globalThis.fetch = async () =>
				new Response('ok', {
					status: 200,
					headers: {
						'content-type': 'application/json',
						'content-length': String(MAX_PUBLIC_API_RESPONSE_BYTES + 1)
					}
				});
			await assert.rejects(
				() =>
					submitPreparedCleanChatRequest(
						{ operation: 'getDevices', method: 'GET', path: '/xrpc/blue.catbird.chat.getDevices' },
						'tok-test'
					),
				/exceeded/
			);

			// 3. Oversized chunked stream with no Content-Length header
			let canceled = false;
			globalThis.fetch = async () => {
				const chunk = new Uint8Array(64 * 1024);
				chunk.fill(0x61); // 'a'
				let sent = 0;
				const stream = new ReadableStream({
					pull(controller) {
						if (sent >= MAX_PUBLIC_API_RESPONSE_BYTES * 2) {
							controller.close();
							return;
						}
						sent += chunk.byteLength;
						controller.enqueue(chunk);
					},
					cancel() {
						canceled = true;
					}
				});
				return new Response(stream, {
					status: 200,
					headers: { 'content-type': 'application/json' }
				});
			};
			await assert.rejects(
				() =>
					submitPreparedCleanChatRequest(
						{ operation: 'getDevices', method: 'GET', path: '/xrpc/blue.catbird.chat.getDevices' },
						'tok-test'
					),
				/streaming ceiling/
			);
			assert.equal(canceled, true, 'oversized stream reader should be canceled');
		} finally {
			globalThis.fetch = origFetch;
		}
	});
});
