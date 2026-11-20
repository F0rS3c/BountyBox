const { assertSafeTargetUrl } = require('./ssrf');

const REQUEST_TIMEOUT_MS = 30000;
const MAX_REDIRECTS = 5;
const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

function classifyFetchError(err, timeoutMs = REQUEST_TIMEOUT_MS) {
  if (!err) return 'connection failed / host unreachable';
  if (err.name === 'TimeoutError' || err.name === 'AbortError') {
    return `target did not respond in ${Math.round(timeoutMs / 1000)}s`;
  }
  const msg = String(err.message || '');
  const code = err.cause?.code || err.code || '';
  if (
    code === 'ECONNREFUSED' ||
    code === 'ENOTFOUND' ||
    code === 'EHOSTUNREACH' ||
    code === 'ENETUNREACH' ||
    code === 'ECONNRESET' ||
    code === 'ETIMEDOUT' ||
    code === 'UND_ERR_CONNECT_TIMEOUT' ||
    /fetch failed/i.test(msg)
  ) {
    return `connection failed / host unreachable (${code || msg})`;
  }
  return msg;
}

async function fetchWithOneRetry(url, init, timeoutMs) {
  let lastErr;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      return await fetch(url, {
        ...init,
        signal: AbortSignal.timeout(timeoutMs)
      });
    } catch (err) {
      lastErr = err;
      const isTimeout = err.name === 'TimeoutError' || err.name === 'AbortError' || err.cause?.code === 'UND_ERR_CONNECT_TIMEOUT';
      if (!isTimeout || attempt === 1) {
        throw err;
      }
    }
  }
  throw lastErr;
}

/**
 * Fetches a URL safely with SSRF checks on the initial URL and every redirect hop,
 * a 30-second timeout, one retry on timeout, and browser User-Agent.
 */
async function safeFetch(rawUrl, options = {}) {
  const {
    method = 'GET',
    headers = {},
    body: reqBody,
    timeoutMs = REQUEST_TIMEOUT_MS,
    maxRedirects = MAX_REDIRECTS,
    maxBodyBytes = 1024 * 1024 // 1 MB cap
  } = options;

  let currentUrl = rawUrl;
  const redirectChain = [];
  const started = Date.now();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const { url: safeUrl } = await assertSafeTargetUrl(currentUrl);

    let res;
    try {
      const fetchInit = {
        method,
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
          ...headers
        },
        redirect: 'manual'
      };
      if (reqBody !== undefined && method !== 'GET' && method !== 'HEAD') {
        fetchInit.body = reqBody;
      }
      res = await fetchWithOneRetry(safeUrl, fetchInit, timeoutMs);
    } catch (err) {
      throw new Error(classifyFetchError(err, timeoutMs));
    }

    const isRedirect = res.status >= 300 && res.status < 400 && res.headers.get('location');
    if (isRedirect && hop < maxRedirects) {
      const nextLocation = new URL(res.headers.get('location'), safeUrl).toString();
      redirectChain.push({ status: res.status, from: safeUrl, to: nextLocation });
      try {
        await res.arrayBuffer();
      } catch {
        // ignore
      }
      currentUrl = nextLocation;
      continue;
    }

    const resHeaders = {};
    res.headers.forEach((value, key) => {
      resHeaders[key.toLowerCase()] = value;
    });

    let body = '';
    let byteLength = 0;
    try {
      const buf = Buffer.from(await res.arrayBuffer());
      byteLength = buf.length;
      body = buf.subarray(0, maxBodyBytes).toString('utf8');
    } catch {
      body = '';
    }

    return {
      ok: res.ok,
      status: res.status,
      statusText: res.statusText,
      headers: resHeaders,
      setCookies: typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [],
      body,
      byteLength,
      finalUrl: safeUrl,
      redirectChain,
      elapsedMs: Date.now() - started
    };
  }

  throw new Error(`Exceeded maximum redirects (${maxRedirects}).`);
}

/**
 * Fetches a known trusted public API endpoint (crt.sh, rdap.org, ipwho.is, archive.org, NVD)
 * with a 30-second timeout, browser UA, redirect following, and one retry on timeout.
 */
async function fetchPublicApi(url, timeoutMs = REQUEST_TIMEOUT_MS, customHeaders = {}) {
  try {
    const res = await fetchWithOneRetry(
      url,
      {
        headers: {
          'User-Agent': USER_AGENT,
          Accept: 'application/json,text/plain,*/*',
          ...customHeaders
        },
        redirect: 'follow'
      },
      timeoutMs
    );
    const text = await res.text();
    return { status: res.status, ok: res.ok, text };
  } catch (err) {
    throw new Error(classifyFetchError(err, timeoutMs));
  }
}

module.exports = { safeFetch, fetchPublicApi, classifyFetchError, REQUEST_TIMEOUT_MS, USER_AGENT };
