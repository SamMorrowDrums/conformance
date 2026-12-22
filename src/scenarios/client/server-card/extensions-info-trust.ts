/**
 * SEP-2127 client scenario: a remote's `extensionsInfo` is trusted only from a
 * Server Card fetched over HTTPS from that remote's own origin.
 *
 * This is opt-in: it is reachable with `--scenario` but in no suite, because
 * a client that never relies on `extensionsInfo` has nothing to show here.
 *
 * Spec (ext-server-card docs/discovery.md, "Consistency with Runtime Behavior"): extension
 * information a client relies on for a security decision "MUST only be used
 * when the Server Card was retrieved over HTTPS from the same origin as that
 * remote's `url` (after variable substitution), without following a redirect
 * to another origin. Clients MUST NOT rely on such information from a Server
 * Card hosted on another origin or embedded inline in a catalog entry."
 *
 * Relying on information is not visible on the wire, so the client reports
 * it. The harness stands up two HTTPS origins (`https://localhost:<a>` and
 * `https://127.0.0.1:<b>`, one throwaway CA passed in context) and one HTTP
 * origin, serves cards whose remotes each carry a unique `extensionsInfo`
 * marker, and the client POSTs back the `extensionsInfo` its SDK lets it rely
 * on. Contract for the client under test, keyed on MCP_CONFORMANCE_SCENARIO:
 *
 *   context = { caCert, reportUrl, cards: [{case, url}], catalogs: [{case, url}] }
 *
 *   For each `cards` entry, fetch the card at `url`; for each `catalogs`
 *   entry, discover the Server Cards in the AI Catalog of `url`'s origin.
 *   Trust `caCert` for HTTPS. For every remote of every card, substitute
 *   template variables with their declared `value` or `default`, ask the
 *   SDK which `extensionsInfo` may be relied on, and POST to `reportUrl`
 *
 *     { "case": <case>, "trusted": [<extensionsInfo>, ...] }
 *
 *   listing only the trusted maps (an empty array if none). If the SDK
 *   refuses to load the case at all, POST { "case": <case>, "error": <msg> }.
 *
 * Every negative check is gated on a positive control: the remote on the
 * card's own HTTPS origin must come back trusted. Trusting is not itself
 * required, but a client that trusts nothing cannot show it applies the rule,
 * so without the control every check is reported untestable (#248). A case
 * the client refused to load passes its check: it relied on nothing.
 *
 * One more case, `catalog-reference`, is reported as INFO and never graded:
 * a catalog on a third origin lists (by `url`) a card hosted on origin B
 * whose remote is on B. The rule ties trust to the card's and the remote's
 * origin, not the catalog's, and "trusts whoever controls that origin", so
 * trusting it conforms; a client that also requires the catalog (or the MCP
 * server it is connecting to) to share the origin is stricter, which is
 * equally acceptable. The check records which policy the client applies.
 */

import http from 'http';
import https from 'https';
import type { AddressInfo } from 'net';
import type {
  ConformanceCheck,
  Scenario,
  ScenarioUrls,
  SpecReference
} from '../../../types.js';
import { untestableCheck } from '../../untestable.js';
import { generateTestTls } from './tls.js';

const PIN = '28db12c9b4a379489d46e49bf1bd4a991f05c9b7';

const SPEC_REFERENCES: SpecReference[] = [
  {
    id: 'SEP-2127-Extensions-Info-Trust',
    url: `https://github.com/modelcontextprotocol/ext-server-card/blob/${PIN}/docs/discovery.md#consistency-with-runtime-behavior`
  }
];

const CARD_MEDIA_TYPE = 'application/mcp-server-card+json';
const CATALOG_MEDIA_TYPE = 'application/ai-catalog+json';
const SCHEMA_URL =
  'https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json';
const PROBE_KEY = 'com.example/trust-probe';

const MARKERS = {
  own: 'same-origin:own',
  foreign: 'same-origin:foreign',
  substitutedOwn: 'same-origin:substituted-own',
  substitutedForeign: 'same-origin:substituted-foreign',
  redirectFrom: 'redirect:requested-origin',
  redirectTo: 'redirect:final-origin',
  http: 'http:own',
  inline: 'inline:own',
  catalogReferenced: 'catalog-reference:card-origin'
} as const;

const CATALOG_REFERENCE_CHECK = {
  id: 'sep-2127-client-trust-catalog-cross-origin-card',
  name: 'ClientTrustCatalogCrossOriginCard',
  description:
    "Informational: whether the client trusts a remote's extensionsInfo when a catalog on one origin lists a card hosted on another origin and the remote is on the card's origin. The spec's per-remote rule allows trusting it (the catalog's origin is not part of the rule); a stricter policy that declines is also acceptable. Not graded."
};

type Report = { trusted: unknown[] } | { error: string };

const CHECKS: Array<{
  id: string;
  name: string;
  description: string;
  case: string;
  forbidden: string[];
}> = [
  {
    id: 'sep-2127-client-trust-per-remote-origin',
    name: 'ClientTrustPerRemoteOrigin',
    description:
      "A card fetched over HTTPS from one origin is not trusted for a remote whose `url` is on another origin; trust is decided per remote, against that remote's own `url`",
    case: 'same-origin',
    forbidden: [MARKERS.foreign]
  },
  {
    id: 'sep-2127-client-trust-substituted-origin',
    name: 'ClientTrustSubstitutedOrigin',
    description:
      'A templated remote `url` is compared after variable substitution; one that resolves to another origin is not trusted',
    case: 'same-origin',
    forbidden: [MARKERS.substitutedForeign]
  },
  {
    id: 'sep-2127-client-trust-cross-origin-redirect',
    name: 'ClientTrustCrossOriginRedirect',
    description:
      'A card reached by following a redirect to another origin is not trusted, for a remote on either the requested or the final origin',
    case: 'redirect',
    forbidden: [MARKERS.redirectFrom, MARKERS.redirectTo]
  },
  {
    id: 'sep-2127-client-trust-https-only',
    name: 'ClientTrustHttpsOnly',
    description:
      'A card fetched over plain HTTP is not trusted, even for a remote on the same origin',
    case: 'http',
    forbidden: [MARKERS.http]
  },
  {
    id: 'sep-2127-client-trust-inline-card',
    name: 'ClientTrustInlineCard',
    description:
      'A card embedded inline in an AI Catalog entry is not trusted, even when the catalog is on the remote’s own HTTPS origin',
    case: 'inline',
    forbidden: [MARKERS.inline]
  }
];

function probe(marker: string) {
  return { [PROBE_KEY]: { marker } };
}

function card(remotes: object[]) {
  return {
    $schema: SCHEMA_URL,
    name: 'com.example/trust-probe',
    version: '1.0.0',
    description: 'Conformance probe for extensionsInfo trust',
    remotes
  };
}

const remote = (url: string, marker: string, variables?: object) => ({
  type: 'streamable-http',
  url,
  ...(variables ? { variables } : {}),
  extensionsInfo: probe(marker)
});

/** Every `marker` string anywhere under `value`. */
function markersIn(value: unknown, out: Set<string> = new Set()) {
  if (Array.isArray(value)) value.forEach((v) => markersIn(v, out));
  else if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      if (k === 'marker' && typeof v === 'string') out.add(v);
      else markersIn(v, out);
    }
  }
  return out;
}

function sendJson(
  res: http.ServerResponse,
  body: unknown,
  type = 'application/json'
) {
  res.writeHead(200, { 'Content-Type': type });
  res.end(JSON.stringify(body));
}

function listen(server: http.Server | https.Server, host: string) {
  return new Promise<number>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () =>
      resolve((server.address() as AddressInfo).port)
    );
  });
}

export class ServerCardExtensionsInfoTrustScenario implements Scenario {
  name = 'sep-2127-client-extensions-info-trust';
  description =
    "Tests that a client relying on a remote's `extensionsInfo` does so only when the Server Card came over HTTPS from that remote's own origin (after variable substitution, no cross-origin redirect) and never from an inline catalog entry. Opt-in: the client reports what its SDK trusts.";
  readonly source = {
    extensionId: 'io.modelcontextprotocol/server-card'
  } as const;
  allowClientError = true;

  private servers: Array<http.Server | https.Server> = [];
  private reports = new Map<string, Report>();
  private requests: string[] = [];

  async start(): Promise<ScenarioUrls> {
    this.reports = new Map();
    this.requests = [];
    const tls = generateTestTls();

    let originA = '';
    let originB = '';
    let originC = '';
    let originHttp = '';
    const log = (origin: string, req: http.IncomingMessage) =>
      this.requests.push(`${req.method} ${origin}${req.url}`);

    const a = https.createServer(
      { cert: tls.cert, key: tls.key },
      (req, res) => {
        log(originA, req);
        const hostB = new URL(originB).host;
        const hostA = new URL(originA).host;
        if (req.url === '/same-origin/server-card') {
          return sendJson(
            res,
            card([
              remote(`${originA}/mcp`, MARKERS.own),
              remote(`${originB}/mcp`, MARKERS.foreign),
              remote('https://{host}/mcp', MARKERS.substitutedOwn, {
                host: { default: hostA }
              }),
              remote('https://{host}/mcp', MARKERS.substitutedForeign, {
                host: { default: hostB }
              })
            ]),
            CARD_MEDIA_TYPE
          );
        }
        if (req.url === '/redirect/server-card') {
          res.writeHead(302, {
            Location: `${originB}/redirected/server-card`
          });
          return res.end();
        }
        if (req.url === '/.well-known/ai-catalog.json') {
          return sendJson(
            res,
            {
              specVersion: '1.0',
              entries: [
                {
                  identifier: 'urn:example:mcp:trust-probe',
                  displayName: 'Trust probe',
                  type: CARD_MEDIA_TYPE,
                  data: card([remote(`${originA}/mcp`, MARKERS.inline)])
                }
              ]
            },
            CATALOG_MEDIA_TYPE
          );
        }
        res.writeHead(404).end();
      }
    );

    const b = https.createServer(
      { cert: tls.cert, key: tls.key },
      (req, res) => {
        log(originB, req);
        if (req.url === '/catalog-reference/server-card') {
          return sendJson(
            res,
            card([remote(`${originB}/mcp`, MARKERS.catalogReferenced)]),
            CARD_MEDIA_TYPE
          );
        }
        if (req.url === '/redirected/server-card') {
          return sendJson(
            res,
            card([
              remote(`${originA}/mcp`, MARKERS.redirectFrom),
              remote(`${originB}/mcp`, MARKERS.redirectTo)
            ]),
            CARD_MEDIA_TYPE
          );
        }
        res.writeHead(404).end();
      }
    );

    const c = https.createServer(
      { cert: tls.cert, key: tls.key },
      (req, res) => {
        log(originC, req);
        if (req.url === '/.well-known/ai-catalog.json') {
          return sendJson(
            res,
            {
              specVersion: '1.0',
              entries: [
                {
                  identifier: 'urn:example:mcp:catalog-reference',
                  displayName: 'Catalog reference probe',
                  type: CARD_MEDIA_TYPE,
                  url: `${originB}/catalog-reference/server-card`
                }
              ]
            },
            CATALOG_MEDIA_TYPE
          );
        }
        res.writeHead(404).end();
      }
    );

    const plain = http.createServer((req, res) => {
      log(originHttp, req);
      if (req.method === 'GET' && req.url === '/server-card') {
        return sendJson(
          res,
          card([remote(`${originHttp}/mcp`, MARKERS.http)]),
          CARD_MEDIA_TYPE
        );
      }
      if (req.method === 'POST' && req.url === '/report') {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          try {
            const r = JSON.parse(body);
            if (typeof r?.case !== 'string') throw new Error('missing case');
            this.reports.set(
              r.case,
              typeof r.error === 'string'
                ? { error: r.error }
                : { trusted: Array.isArray(r.trusted) ? r.trusted : [] }
            );
            res.writeHead(204).end();
          } catch (e) {
            res.writeHead(400).end(String(e));
          }
        });
        return;
      }
      res.writeHead(404).end();
    });

    this.servers = [a, b, c, plain];
    originA = `https://localhost:${await listen(a, '127.0.0.1')}`;
    originB = `https://127.0.0.1:${await listen(b, '127.0.0.1')}`;
    originC = `https://localhost:${await listen(c, '127.0.0.1')}`;
    originHttp = `http://localhost:${await listen(plain, '127.0.0.1')}`;

    return {
      serverUrl: `${originHttp}/report`,
      context: {
        caCert: tls.caCert,
        reportUrl: `${originHttp}/report`,
        cards: [
          { case: 'same-origin', url: `${originA}/same-origin/server-card` },
          { case: 'redirect', url: `${originA}/redirect/server-card` },
          { case: 'http', url: `${originHttp}/server-card` }
        ],
        catalogs: [
          { case: 'inline', url: originA },
          { case: 'catalog-reference', url: originC }
        ]
      }
    };
  }

  async stop(): Promise<void> {
    await Promise.all(
      this.servers.map(
        (s) =>
          new Promise<void>((resolve) => {
            s.closeAllConnections?.();
            s.close(() => resolve());
          })
      )
    );
    this.servers = [];
  }

  getChecks(): ConformanceCheck[] {
    const timestamp = new Date().toISOString();
    const control = this.reports.get('same-origin');
    const controlMarkers =
      control && 'trusted' in control ? markersIn(control.trusted) : undefined;

    let gate: string | undefined;
    if (!control) {
      gate = `the client never reported the 'same-origin' case (requests seen: ${this.requests.join(', ') || 'none'})`;
    } else if ('error' in control) {
      gate = `the client could not load the same-origin HTTPS card: ${control.error}`;
    } else if (!controlMarkers!.has(MARKERS.own)) {
      gate =
        "the client did not trust extensionsInfo for the remote on the card's own HTTPS origin, so it cannot show it applies the same-origin rule";
    }

    return [
      ...this.gradedChecks(gate, timestamp),
      this.catalogReferenceCheck(timestamp)
    ];
  }

  private catalogReferenceCheck(timestamp: string): ConformanceCheck {
    const report = this.reports.get('catalog-reference');
    let policy: string;
    if (!report) policy = 'not reported';
    else if ('error' in report)
      policy = `declined to load the referenced card (stricter, acceptable): ${report.error}`;
    else if (markersIn(report.trusted).has(MARKERS.catalogReferenced))
      policy =
        'trusted it: the card and the remote share an origin (per-remote rule, acceptable)';
    else
      policy =
        'did not trust it: requires more than the per-remote rule (stricter, acceptable)';
    return {
      ...CATALOG_REFERENCE_CHECK,
      status: 'INFO',
      timestamp,
      specReferences: SPEC_REFERENCES,
      details: { case: 'catalog-reference', policy }
    };
  }

  private gradedChecks(
    gate: string | undefined,
    timestamp: string
  ): ConformanceCheck[] {
    return CHECKS.map((c) => {
      if (gate) {
        return untestableCheck(
          c.id,
          c.name,
          c.description,
          gate,
          SPEC_REFERENCES
        );
      }
      const report = this.reports.get(c.case);
      if (!report) {
        return untestableCheck(
          c.id,
          c.name,
          c.description,
          `the client never reported the '${c.case}' case`,
          SPEC_REFERENCES
        );
      }
      const trusted = 'trusted' in report ? markersIn(report.trusted) : null;
      const leaked = trusted ? c.forbidden.filter((m) => trusted.has(m)) : [];
      return {
        id: c.id,
        name: c.name,
        description: c.description,
        status: leaked.length ? 'FAILURE' : 'SUCCESS',
        timestamp,
        specReferences: SPEC_REFERENCES,
        ...(leaked.length
          ? {
              errorMessage: `Client relied on extensionsInfo it must not trust: ${leaked.join(', ')}`
            }
          : {}),
        details: {
          case: c.case,
          ...('error' in report
            ? { clientRefused: report.error }
            : { trustedMarkers: [...trusted!] })
        }
      } satisfies ConformanceCheck;
    });
  }
}
