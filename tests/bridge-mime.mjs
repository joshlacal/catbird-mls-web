import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { avatarBytesToObjectUrl } from '../ts/bridge.ts';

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
