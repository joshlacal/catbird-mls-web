//! Shared `globalThis.fetch` RAII restore guard and stateless JS response / DID-document helpers.
#![allow(dead_code)]

use wasm_bindgen::prelude::*;

#[wasm_bindgen(inline_js = r#"
const savedFetches = [];

function ensureHelpers() {
  if (globalThis.__catbirdTestFetch) return;
  const jsonReply = (url, body, status = 200) => {
    const r = new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });
    Object.defineProperty(r, 'url', { value: url });
    return r;
  };
  const carReply = (url, base64, status = 200) => {
    const raw = atob(base64);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
    const r = new Response(bytes, {
      status,
      headers: { 'content-type': 'application/vnd.ipld.car' },
    });
    Object.defineProperty(r, 'url', { value: url });
    return r;
  };
  const handlePlcDidDoc = (request, url, pdsRepo, pdsEndpoint) => {
    const did = decodeURIComponent(url.pathname.slice(1));
    return jsonReply(request.url, JSON.parse(pdsRepo('doc', did, pdsEndpoint, '', '')));
  };
  const handlePdsRepoOp = (nsid, request, url, text, records, pdsRepo) => {
    const q = (name) => url.searchParams.get(name);
    switch (nsid) {
      case 'com.atproto.repo.createRecord':
      case 'com.atproto.repo.putRecord': {
        const r = JSON.parse(text);
        const uri = `at://${r.repo}/${r.collection}/${r.rkey}`;
        records[uri] = r.record;
        return jsonReply(request.url, {
          uri,
          cid: pdsRepo('cid', JSON.stringify(r.record), '', '', ''),
        });
      }
      case 'com.atproto.repo.getRecord': {
        const uri = `at://${q('repo')}/${q('collection')}/${q('rkey')}`;
        return uri in records
          ? jsonReply(request.url, {
              uri,
              cid: pdsRepo('cid', JSON.stringify(records[uri]), '', '', ''),
              value: records[uri],
            })
          : jsonReply(request.url, { error: 'RecordNotFound', message: uri }, 400);
      }
      case 'com.atproto.repo.listRecords': {
        const prefix = `at://${q('repo')}/${q('collection')}/`;
        return jsonReply(request.url, {
          records: Object.entries(records)
            .filter(([uri]) => uri.startsWith(prefix))
            .map(([uri, value]) => ({
              uri,
              cid: pdsRepo('cid', JSON.stringify(value), '', '', ''),
              value,
            })),
        });
      }
      case 'com.atproto.sync.getRecord': {
        const did = q('did');
        const col = q('collection');
        const rkey = q('rkey');
        const uri = `at://${did}/${col}/${rkey}`;
        if (!(uri in records)) {
          return jsonReply(request.url, { error: 'RecordNotFound' }, 404);
        }
        const b64 = pdsRepo('car', did, col, rkey, JSON.stringify(records[uri]));
        return carReply(request.url, b64);
      }
      default:
        return null;
    }
  };
  globalThis.__catbirdTestFetch = {
    jsonReply,
    carReply,
    handlePlcDidDoc,
    handlePdsRepoOp,
  };
}

export function captureFetch() {
  ensureHelpers();
  savedFetches.push(globalThis.fetch);
}

export function restoreCapturedFetch() {
  if (savedFetches.length > 0) {
    globalThis.fetch = savedFetches.pop();
  }
}
"#)]
extern "C" {
    fn captureFetch();
    fn restoreCapturedFetch();
}

/// RAII guard that captures `globalThis.fetch` before a suite installs its mock
/// and restores it on `Drop`.
pub struct RestoreFetch {
    extra_cleanup: Option<fn()>,
}

impl RestoreFetch {
    /// Capture the current `globalThis.fetch` and ensure `globalThis.__catbirdTestFetch` is ready.
    pub fn capture() -> Self {
        captureFetch();
        Self {
            extra_cleanup: None,
        }
    }

    /// Capture `globalThis.fetch` and also run `cleanup` before restoring fetch on `Drop`.
    pub fn capture_with_cleanup(cleanup: fn()) -> Self {
        captureFetch();
        Self {
            extra_cleanup: Some(cleanup),
        }
    }
}

impl Drop for RestoreFetch {
    fn drop(&mut self) {
        if let Some(cleanup) = self.extra_cleanup.take() {
            cleanup();
        }
        restoreCapturedFetch();
    }
}
