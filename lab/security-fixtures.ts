import type { ServerResponse } from 'node:http';

export const securityFixtureSecrets = {
  cookie: 'wie_m4_fixture_cookie_71',
  secureCookie: 'wie_m4_fixture_cookie_72',
  preference: 'wie_m4_fixture_pref_73',
  header: 'wie_m4_fixture_header_74',
  unrestricted: 'wie_m4_fixture_unrestricted_75',
  query: 'wie_m4_fixture_query_76',
  json: 'wie_m4_fixture_json_77',
  script: 'wie_m4_fixture_script_78',
  nonce: 'wieM4FixtureNonce79',
} as const;
const sample = securityFixtureSecrets;

export function serveSecurityFixture(path: string, res: ServerResponse,
    send: (res: ServerResponse, mime: string, body: string) => void): boolean {
  switch (path) {
    case '/phase04/insecure':
      res.setHeader('Content-Security-Policy-Report-Only', "script-src 'nonce-" + sample.nonce + "'; frame-ancestors 'self'");
      res.setHeader('Referrer-Policy', 'unsafe-url');
      res.setHeader('Authentication-Info', 'nextnonce="' + sample.header + '"');
      res.setHeader('X-WIE-Fixture', sample.unrestricted);
      res.setHeader('Set-Cookie', [
        'wie_session_insecure=' + sample.cookie + '; Path=/; Expires=Wed, 09 Jun 2038 10:18:14 GMT',
        'wie_preference=' + sample.preference + '; SameSite=None',
      ]);
      send(res, 'text/html', '<!doctype html><title>WIE security fixture</title><iframe src="/phase04/secure"></iframe>' +
        '<script src="/phase04/insecure.js" defer></script>');
      return true;
    case '/phase04/secure':
      res.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'self'; object-src 'none'");
      res.setHeader('X-Frame-Options', 'SAMEORIGIN');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Set-Cookie', 'wie_session_secure=' + sample.secureCookie + '; Path=/; HttpOnly; Secure; SameSite=Strict');
      send(res, 'text/html', '<!doctype html><title>WIE protected fixture</title><script src="/phase04/secure.js" defer></script>');
      return true;
    case '/phase04/insecure.js':
      send(res, 'application/javascript', [
        'function display(account) { if (account.isAdmin) document.title = "Privileged view"; }',
        'function demo() { localStorage.setItem("access_token", "' + sample.script + '"); }',
        'void fetch("/phase04/leaky-data?access_token=' + sample.query + '").then(response => response.json());',
      ].join('\n'));
      return true;
    case '/phase04/secure.js':
      res.setHeader('X-Content-Type-Options', 'nosniff');
      send(res, 'application/javascript', 'void fetch("/phase04/private-data").then(response => response.json());');
      return true;
    case '/phase04/leaky-data':
    case '/phase04/private-data':
      res.setHeader('Cache-Control', path.endsWith('/private-data') ? 'private, no-store' : 'public, s-maxage=60');
      send(res, 'application/json', JSON.stringify({ credentials: { access_token: sample.json } }));
      return true;
    default: return false;
  }
}
