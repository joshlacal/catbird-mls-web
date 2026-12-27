import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
	avatarBytesToObjectUrl,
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

describe('getWasm lazy loader recovery and submitPreparedCleanChatRequest URL safety', () => {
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

	it('normalizes trailing baseUrl slashes and rejects non-origin-relative prepared paths', async () => {
		const origFetch = globalThis.fetch;
		const seenUrls = [];
		globalThis.fetch = async (url) => {
			seenUrls.push(String(url));
			return new Response('{"ok":true}', {
				status: 200,
				headers: { 'content-type': 'application/json' }
			});
		};
		try {
			const res = await submitPreparedCleanChatRequest(
				{ operation: 'getConversations', method: 'GET', path: '/xrpc/blue.catbird.chat.getConversations' },
				'tok-test',
				'did:web:chat.catbird.blue#atproto_mls',
				'https://api.catbird.blue///'
			);
			assert.equal(res.status, 200);
			assert.deepEqual(seenUrls, ['https://api.catbird.blue/xrpc/blue.catbird.chat.getConversations']);

			for (const badPath of [
				'https://evil.example/xrpc/test',
				'//evil.example/xrpc/test',
				'/\\evil.example/xrpc/test',
				'/\\\\evil.example/xrpc/test',
				'xrpc/missing-leading-slash'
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
		} finally {
			globalThis.fetch = origFetch;
		}
	});
});
