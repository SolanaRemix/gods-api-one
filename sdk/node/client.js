function normalizeBaseUrl(baseUrl) {
  const url = new URL(baseUrl);
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const loopback = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';

  if (url.username || url.password || url.search || url.hash ||
      url.pathname.replace(/\/+$/, '') !== '/v1') {
    throw new TypeError('baseUrl must be an origin with the /v1 path and no credentials or query');
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new TypeError('baseUrl must use HTTPS except for loopback development');
  }

  return `${url.origin}/v1/`;
}

function pathSegment(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new TypeError('resource identifiers must be nonempty strings');
  }
  return encodeURIComponent(value);
}

function responseErrorCode(payload) {
  return typeof payload?.error === 'string' &&
    /^[a-z][a-z0-9_]{0,63}$/.test(payload.error)
    ? payload.error
    : 'unexpected_response';
}

function responseRetryAfter(response) {
  const value = response.headers.get('retry-after');
  if (typeof value !== 'string' || !/^\d+$/.test(value)) return null;
  const seconds = Number(value);
  return Number.isSafeInteger(seconds) && seconds > 0 ? seconds : null;
}

function validApiToken(token) {
  return typeof token === 'string' &&
    /^(?:gods_)?[A-Za-z0-9_-]{43}$/.test(token);
}

export class GodsApiError extends Error {
  constructor(status, code, retryAfterSeconds = null) {
    super(code);
    this.name = 'GodsApiError';
    this.status = status;
    this.code = code;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export class GodsApiClient {
  #sessionToken;

  constructor({ baseUrl, token = null, fetchImpl = globalThis.fetch } = {}) {
    if (typeof baseUrl !== 'string') throw new TypeError('baseUrl is required');
    if (typeof fetchImpl !== 'function') throw new TypeError('fetchImpl must be a function');
    if (token !== null && !validApiToken(token)) {
      throw new TypeError('token must be a valid session token or project API key');
    }
    this.baseUrl = normalizeBaseUrl(baseUrl);
    this.#sessionToken = token;
    this.fetchImpl = fetchImpl;
  }

  async #request(path, { method = 'GET', body, token, signal } = {}) {
    const url = new URL(path, this.baseUrl);
    const credential = token === undefined ? this.#sessionToken : token;
    const headers = { accept: 'application/json' };

    if (credential !== null && credential !== undefined) {
      if (!validApiToken(credential)) {
        throw new TypeError('token must be a valid session token or project API key');
      }
      headers.authorization = 'Bear' + 'er ' + credential;
    }
    if (body !== undefined) headers['content-type'] = 'application/json';

    const response = await this.fetchImpl(url, {
      method,
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      ...(signal === undefined ? {} : { signal })
    });

    if (response.status === 204) return null;

    let payload;
    try {
      payload = await response.json();
    } catch {
      throw new GodsApiError(response.status, 'unexpected_response');
    }
    if (!response.ok) {
      throw new GodsApiError(
        response.status,
        responseErrorCode(payload),
        responseRetryAfter(response)
      );
    }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      throw new GodsApiError(response.status, 'unexpected_response');
    }
    return payload;
  }

  async register(input, { signal } = {}) {
    const result = await this.#request('auth/register', {
      method: 'POST',
      body: input,
      token: null,
      signal
    });
    if (typeof result.token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(result.token)) {
      throw new GodsApiError(502, 'unexpected_response');
    }
    this.#sessionToken = result.token;
    return result;
  }

  async login(input, { signal } = {}) {
    const result = await this.#request('auth/login', {
      method: 'POST',
      body: input,
      token: null,
      signal
    });
    if (typeof result.token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(result.token)) {
      throw new GodsApiError(502, 'unexpected_response');
    }
    this.#sessionToken = result.token;
    return result;
  }

  me({ signal } = {}) {
    return this.#request('auth/me', { signal });
  }

  changePassword(input, { signal } = {}) {
    return this.#request('auth/change-password', {
      method: 'POST',
      body: input,
      signal
    });
  }

  async logout({ signal } = {}) {
    const result = await this.#request('auth/logout', { method: 'POST', signal });
    this.#sessionToken = null;
    return result;
  }

  listSessions({ signal } = {}) {
    return this.#request('auth/sessions', { signal });
  }

  revokeSession(sessionId, { signal } = {}) {
    return this.#request(`auth/sessions/${pathSegment(sessionId)}`, {
      method: 'DELETE',
      signal
    });
  }

  listProjects(organizationId, { signal } = {}) {
    if (typeof organizationId !== 'string' || organizationId.length === 0) {
      throw new TypeError('organizationId must be a nonempty string');
    }
    const query = new URLSearchParams({ organizationId });
    return this.#request(`projects?${query}`, { signal });
  }

  createProject(input, { signal } = {}) {
    return this.#request('projects', { method: 'POST', body: input, signal });
  }

  deleteProject(projectId, { signal } = {}) {
    return this.#request(`projects/${pathSegment(projectId)}`, {
      method: 'DELETE',
      signal
    });
  }

  listAuditEvents(organizationId, { limit, cursor, signal } = {}) {
    const query = new URLSearchParams();
    if (limit !== undefined) query.set('limit', String(limit));
    if (cursor !== undefined) query.set('cursor', cursor);
    const suffix = query.size ? `?${query}` : '';
    return this.#request(
      `organizations/${pathSegment(organizationId)}/audit-events${suffix}`,
      { signal }
    );
  }

  listEnvironments(projectId, { signal } = {}) {
    return this.#request(`projects/${pathSegment(projectId)}/environments`, { signal });
  }

  createEnvironment(projectId, input, { signal } = {}) {
    return this.#request(`projects/${pathSegment(projectId)}/environments`, {
      method: 'POST',
      body: input,
      signal
    });
  }

  listApiKeys(projectId, { signal } = {}) {
    return this.#request(`projects/${pathSegment(projectId)}/api-keys`, { signal });
  }

  createApiKey(projectId, input, { signal } = {}) {
    return this.#request(`projects/${pathSegment(projectId)}/api-keys`, {
      method: 'POST',
      body: input,
      signal
    });
  }

  revokeApiKey(projectId, keyId, { signal } = {}) {
    return this.#request(
      `projects/${pathSegment(projectId)}/api-keys/${pathSegment(keyId)}`,
      { method: 'DELETE', signal }
    );
  }

  invoke(apiKey, input, { signal } = {}) {
    return this.#request('gateway/invoke', {
      method: 'POST',
      body: input,
      token: apiKey,
      signal
    });
  }
}
