import { afterAll, beforeEach, describe, expect, test } from 'bun:test';
import { CSRF_COOKIE, CSRF_HEADER, SESSION_COOKIE, createApp } from './app';
import type { Config } from './config';
import { Sessions } from './sessions';
import type { AuthorizationRequest, IdentityProvider, Tokens } from './staff';

/** The requests the fake API got: where to, and with which token. */
const received: { url: string; authorization: string | null; cookie: string | null; body: string }[] = [];
const api = Bun.serve({
  port: 0,
  fetch: async (request) => {
    received.push({
      url: new URL(request.url).pathname + new URL(request.url).search,
      authorization: request.headers.get('authorization'),
      cookie: request.headers.get('cookie'),
      body: await request.text(),
    });
    return Response.json({ ok: true });
  },
});
afterAll(() => api.stop());

const HOUR = 3_600_000;
let clock = Date.parse('2026-12-02T12:00:00Z');
const now = () => clock;

function jwt(claims: Record<string, unknown>): string {
  const part = (value: object) => Buffer.from(JSON.stringify(value)).toString('base64url');
  return `${part({ alg: 'none' })}.${part(claims)}.signature`;
}

const config: Config = {
  port: 0,
  publicUrl: 'http://localhost:4201',
  issuer: 'http://localhost:8082',
  clientId: 'poi-bff-dev',
  clientSecret: 'secret',
  poi: { url: `http://localhost:${api.port}/api/v1`, scope: 'openid profile poi-api-dev' },
  sessionMaxMs: 9 * HOUR,
  secureCookies: false,
  staticDir: null,
};

/** Staff, answering each code with a poi token, and renewing while allowed. */
class FakeStaff implements IdentityProvider {
  requests: AuthorizationRequest[] = [];
  renewable = true;
  refreshed = 0;
  /** The access token's claims each code is answered with, until one names a role to act as. */
  access: (scope: string) => Record<string, unknown> = () => ({ roles: ['planner'] });

  async authorizationUrl(request: AuthorizationRequest): Promise<URL> {
    this.requests.push(request);
    return new URL(`${config.issuer}/oauth2/authorize?state=${request.state}&scope=${encodeURIComponent(request.scope)}`);
  }

  async exchange(): Promise<Tokens> {
    return this.tokens(this.access(this.requests.at(-1)?.scope ?? ''));
  }

  async refresh(): Promise<Tokens> {
    if (!this.renewable) {
      throw new Error('invalid_grant');
    }
    this.refreshed++;
    return this.tokens();
  }

  async logoutUrl(idTokenHint: string | null): Promise<URL> {
    const url = new URL(`${config.issuer}/connect/logout`);
    url.searchParams.set(idTokenHint ? 'id_token_hint' : 'client_id', idTokenHint ?? config.clientId);
    return url;
  }

  private tokens(access: Record<string, unknown> = { roles: ['planner'] }): Tokens {
    return {
      grant: { accessToken: jwt(access), refreshToken: 'poi-refresh', expiresAt: clock + 5 * 60_000 },
      idToken: jwt({ sub: 'person', exp: (clock + 30 * 60_000) / 1000 }),
    };
  }
}

let staff: FakeStaff;
let app: ReturnType<typeof createApp>;

/** A browser: keeps the cookies the BFF sets and sends them back. */
class Browser {
  cookies = new Map<string, string>();

  async request(path: string, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    headers.set('cookie', [...this.cookies].map(([name, value]) => `${name}=${value}`).join('; '));
    const response = await app.request(`http://localhost:4201${path}`, { ...init, headers });
    for (const cookie of response.headers.getSetCookie()) {
      const [pair, ...attributes] = cookie.split(';');
      const [name, value] = pair!.split('=');
      const expired = attributes.some((attribute) => attribute.trim().toLowerCase() === 'max-age=0');
      if (expired || !value) {
        this.cookies.delete(name!);
      } else {
        this.cookies.set(name!, value);
      }
    }
    return response;
  }

  /** Follows a login through staff, which answers with `error` when given one. */
  async logIn(returnUrl = '/plans', error?: string): Promise<Response> {
    const start = await this.request(`/bff/login?returnUrl=${encodeURIComponent(returnUrl)}`);
    return this.answer(start, error);
  }

  async answer(redirect: Response, error?: string): Promise<Response> {
    const authorize = new URL(redirect.headers.get('location')!);
    const state = authorize.searchParams.get('state')!;
    return this.request(`/bff/callback?${error ? `error=${error}` : 'code=poi'}&state=${state}`);
  }

  csrf(): Record<string, string> {
    return { [CSRF_HEADER]: this.cookies.get(CSRF_COOKIE)! };
  }
}

beforeEach(() => {
  received.length = 0;
  staff = new FakeStaff();
  app = createApp({ config, staff, sessions: new Sessions(now), now });
});

describe('logging in', () => {
  test("gets a poi token and goes where the person was headed", async () => {
    const browser = new Browser();

    const landing = await browser.logIn('/plans');

    expect(landing.headers.get('location')).toBe('/plans');
    expect(staff.requests.map(({ scope, silent }) => [scope, silent])).toEqual([['openid profile poi-api-dev', false]]);
    const me = (await (await browser.request('/bff/me')).json()) as {
      idToken: { sub: string };
      accessToken: { roles: string[] };
    };
    expect(me.idToken.sub).toBe('person');
    expect(me.accessToken.roles).toEqual(['planner']);
  });

  test('asks staff for the role the person picked', async () => {
    const browser = new Browser();
    await browser.answer(await browser.request('/bff/login?returnUrl=%2Fplans&role=analyst'));

    expect(staff.requests.at(-1)?.scope).toBe('openid profile poi-api-dev act-as:analyst');
  });

  test('acts as the widest role held when staff gave none', async () => {
    staff.access = (scope) => {
      const asked = scope.match(/act-as:(\S+)/)?.[1];
      return { roles: asked ? [asked] : [], eligible_roles: ['member', 'analyst', 'planner'] };
    };
    const browser = new Browser();

    const retry = await browser.logIn('/plans');
    const landing = await browser.answer(await browser.request(retry.headers.get('location')!));

    expect(landing.headers.get('location')).toBe('/plans');
    expect(staff.requests.map(({ scope, silent }) => [scope, silent])).toEqual([
      ['openid profile poi-api-dev', false],
      ['openid profile poi-api-dev act-as:planner', true],
    ]);
  });

  test('leaves without a role someone holding none of poi\'s', async () => {
    staff.access = () => ({ roles: [], eligible_roles: ['member', 'other'] });

    const landing = await new Browser().logIn('/plans');

    expect(landing.headers.get('location')).toBe('/plans');
  });

  test('refuses a role that is not one', async () => {
    const response = await new Browser().request('/bff/login?role=planner%20openid');

    expect(response.status).toBe(400);
    expect(staff.requests).toEqual([]);
  });

  test('tells how many seconds the login has left', async () => {
    const browser = new Browser();
    await browser.logIn();
    clock += HOUR;

    const me = (await (await browser.request('/bff/me')).json()) as { expiresIn: number };

    expect(me.expiresIn).toBe(8 * 3600);
  });

  test('gives the browser only a session cookie it cannot read, and the CSRF token it must echo', async () => {
    const browser = new Browser();
    const start = await browser.request('/bff/login');

    const cookies = start.headers.getSetCookie();
    expect(cookies.find((cookie) => cookie.startsWith(SESSION_COOKIE))).toContain('HttpOnly');
    expect(cookies.find((cookie) => cookie.startsWith(CSRF_COOKIE))).not.toContain('HttpOnly');
  });

  test('hands out a new session once the person logs in', async () => {
    const browser = new Browser();
    await browser.request('/bff/login');
    const before = browser.cookies.get(SESSION_COOKIE);

    await browser.answer(await browser.request('/bff/login'));

    expect(browser.cookies.get(SESSION_COOKIE)).not.toBe(before);
  });

  test('a silent login staff cannot complete without the person ends on the welcome page', async () => {
    const browser = new Browser();
    const start = await browser.request('/bff/login?returnUrl=%2Fplans&prompt=none');

    const landing = await browser.answer(start, 'login_required');

    expect(landing.headers.get('location')).toBe('/welcome?returnUrl=%2Fplans&signedOut');
  });

  test('a login staff refuses ends on the failure page', async () => {
    const landing = await new Browser().logIn('/plans', 'access_denied');

    expect(landing.headers.get('location')).toBe('/sign-in-failed?returnUrl=%2Fplans');
  });

  test('a callback nobody asked for is a failed login', async () => {
    const landing = await new Browser().request('/bff/callback?code=poi&state=forged');

    expect(landing.headers.get('location')).toBe('/sign-in-failed');
  });

  test('never returns anywhere outside the SPA', async () => {
    const landing = await new Browser().logIn('//elsewhere.example/');

    expect(landing.headers.get('location')).toBe('/');
  });
});

describe('calling poi', () => {
  test('sends poi the token staff issued for it, and none of the browser cookies', async () => {
    const browser = new Browser();
    await browser.logIn();

    await browser.request('/api/poi/plans');
    await browser.request('/api/poi/plans', {
      method: 'POST',
      headers: { ...browser.csrf(), 'content-type': 'application/json' },
      body: '{"code":"POI-2027"}',
    });

    expect(received.map(({ url, cookie, body }) => ({ url, cookie, body }))).toEqual([
      { url: '/api/v1/plans', cookie: null, body: '' },
      { url: '/api/v1/plans', cookie: null, body: '{"code":"POI-2027"}' },
    ]);
    expect(received.every(({ authorization }) => authorization?.startsWith('Bearer ey'))).toBe(true);
  });

  test('refuses a change that does not echo the CSRF token', async () => {
    const browser = new Browser();
    await browser.logIn();

    const response = await browser.request('/api/poi/plans', { method: 'POST', body: '{}' });

    expect(response.status).toBe(403);
    expect(received).toEqual([]);
  });

  test('answers 401 without a session', async () => {
    expect((await new Browser().request('/api/poi/plans')).status).toBe(401);
    expect((await new Browser().request('/bff/me')).status).toBe(401);
  });

  test('renews a token about to expire without the person noticing', async () => {
    const browser = new Browser();
    await browser.logIn();
    clock += 5 * 60_000;

    const response = await browser.request('/api/poi/plans');

    expect(response.status).toBe(200);
    expect(staff.refreshed).toBe(1);
  });

  test('answers 401 once staff no longer renews the login, and forgets the session', async () => {
    const browser = new Browser();
    await browser.logIn();
    clock += 5 * 60_000;
    staff.renewable = false;

    expect((await browser.request('/api/poi/plans')).status).toBe(401);
    staff.renewable = true;
    expect((await browser.request('/bff/me')).status).toBe(401);
  });

  test('answers 401 once the login has lasted its maximum', async () => {
    const browser = new Browser();
    await browser.logIn();
    clock += 9 * HOUR;

    expect((await browser.request('/api/poi/plans')).status).toBe(401);
  });
});

describe('logging out', () => {
  test('ends the session here and sends the browser to staff with the ID token', async () => {
    const browser = new Browser();
    await browser.logIn();

    const logout = await browser.request('/bff/logout', {
      method: 'POST',
      body: new URLSearchParams({ _csrf: browser.cookies.get(CSRF_COOKIE)! }),
    });

    expect(logout.status).toBe(303);
    expect(new URL(logout.headers.get('location')!).searchParams.has('id_token_hint')).toBe(true);
    expect((await browser.request('/bff/me')).status).toBe(401);
  });

  test('names the application instead once the ID token has expired', async () => {
    const browser = new Browser();
    await browser.logIn();
    clock += 31 * 60_000;
    staff.renewable = false;

    const logout = await browser.request('/bff/logout', {
      method: 'POST',
      body: new URLSearchParams({ _csrf: browser.cookies.get(CSRF_COOKIE)! }),
    });

    expect(new URL(logout.headers.get('location')!).searchParams.get('client_id')).toBe('poi-bff-dev');
  });

  test('refuses a logout another site sends', async () => {
    const browser = new Browser();
    await browser.logIn();

    const logout = await browser.request('/bff/logout', { method: 'POST', body: new URLSearchParams() });

    expect(logout.status).toBe(403);
    expect((await browser.request('/bff/me')).status).toBe(200);
  });
});
