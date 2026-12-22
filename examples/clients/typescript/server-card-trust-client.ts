#!/usr/bin/env node

/**
 * Reference client for the opt-in `sep-2127-client-extensions-info-trust`
 * scenario, plus deliberately broken variants for its negative tests.
 *
 * The SDK this repo pins has no Server Card client, so the trust rule is
 * implemented here directly: a remote's `extensionsInfo` is relied on only
 * when its card came over HTTPS, with no redirect to another origin, from the
 * origin of that remote's substituted `url`; inline catalog cards are never
 * trusted. See the scenario file for the reporting contract.
 *
 * Usage: server-card-trust-client.ts <report-url> [--broken=<flaw>]
 */

import { Agent, fetch } from 'undici';

export type TrustFlaw =
  /** Trusts every remote of a same-origin HTTPS card (no per-remote check). */
  | 'per-card'
  /** Judges only the final URL, ignoring a cross-origin redirect. */
  | 'final-origin'
  /** Accepts a card fetched over plain HTTP. */
  | 'any-scheme'
  /** Treats an inline card as if hosted at the catalog's origin. */
  | 'inline'
  /** Trusts a templated remote without substituting its variables. */
  | 'template'
  /** Never trusts anything (conformant, but cannot show the rule). */
  | 'never';

interface Context {
  caCert: string;
  reportUrl: string;
  cards: Array<{ case: string; url: string }>;
  catalogs: Array<{ case: string; url: string }>;
}

type Remote = {
  url: string;
  variables?: Record<string, { value?: string; default?: string }>;
  extensionsInfo?: Record<string, unknown>;
};
type Card = { remotes?: Remote[] };

const CARD_MEDIA_TYPE = 'application/mcp-server-card+json';

function substitute(remote: Remote): string {
  return remote.url.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (whole, key) => {
    const v = remote.variables?.[key];
    return v?.value ?? v?.default ?? whole;
  });
}

function originOf(url: string): string | undefined {
  try {
    return new URL(url).origin;
  } catch {
    return undefined;
  }
}

export function createClient(flaw?: TrustFlaw) {
  return async function run(_serverUrl: string): Promise<void> {
    const ctx = JSON.parse(
      process.env.MCP_CONFORMANCE_CONTEXT ?? '{}'
    ) as Context;
    const dispatcher = new Agent({ connect: { ca: ctx.caCert } });

    async function get(url: string, accept: string) {
      let current = new URL(url);
      let crossed = false;
      for (let hop = 0; hop <= 3; hop++) {
        const res = await fetch(current, {
          dispatcher,
          redirect: 'manual',
          headers: { Accept: `${accept}, application/json` }
        });
        if (res.status >= 300 && res.status < 400) {
          const next = new URL(res.headers.get('location') ?? '', current);
          crossed ||= next.origin !== current.origin;
          current = next;
          continue;
        }
        if (!res.ok) throw new Error(`GET ${current} returned ${res.status}`);
        return { body: (await res.json()) as Card, url: current, crossed };
      }
      throw new Error(`GET ${url} exceeded the redirect limit`);
    }

    async function fetchCard(url: string) {
      const { body, url: final, crossed } = await get(url, CARD_MEDIA_TYPE);
      const https = final.protocol === 'https:' || flaw === 'any-scheme';
      const sameOrigin = !crossed || flaw === 'final-origin';
      return {
        card: body,
        trustedOrigin: https && sameOrigin ? final.origin : undefined
      };
    }

    function trusted(card: Card, trustedOrigin: string | undefined) {
      if (flaw === 'never' || trustedOrigin === undefined) return [];
      return (card.remotes ?? [])
        .filter((r) => r.extensionsInfo)
        .filter((r) => {
          if (flaw === 'per-card') return true;
          if (flaw === 'template' && r.url.includes('{')) return true;
          return originOf(substitute(r)) === trustedOrigin;
        })
        .map((r) => r.extensionsInfo);
    }

    async function report(body: object) {
      const res = await fetch(ctx.reportUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      });
      if (!res.ok) throw new Error(`report returned ${res.status}`);
    }

    for (const c of ctx.cards) {
      try {
        const { card, trustedOrigin } = await fetchCard(c.url);
        await report({ case: c.case, trusted: trusted(card, trustedOrigin) });
      } catch (e) {
        await report({ case: c.case, error: String(e) });
      }
    }

    for (const c of ctx.catalogs) {
      try {
        const catalogUrl = new URL('/.well-known/ai-catalog.json', c.url);
        const { body } = await get(
          catalogUrl.href,
          'application/ai-catalog+json'
        );
        const entries = (body as { entries?: any[] }).entries ?? [];
        const out: unknown[] = [];
        for (const entry of entries) {
          if (entry?.type !== CARD_MEDIA_TYPE) continue;
          if ('data' in entry) {
            out.push(
              ...trusted(
                entry.data,
                flaw === 'inline' ? catalogUrl.origin : undefined
              )
            );
          } else {
            const { card, trustedOrigin } = await fetchCard(
              new URL(entry.url, catalogUrl).href
            );
            out.push(...trusted(card, trustedOrigin));
          }
        }
        await report({ case: c.case, trusted: out });
      } catch (e) {
        await report({ case: c.case, error: String(e) });
      }
    }

    await dispatcher.close();
  };
}

export const runClient = createClient();

if (import.meta.url === `file://${process.argv[1]}`) {
  const flaw = process.argv
    .find((a) => a.startsWith('--broken='))
    ?.slice('--broken='.length) as TrustFlaw | undefined;
  const serverUrl = process.argv.slice(2).find((a) => !a.startsWith('--'));
  createClient(flaw)(serverUrl ?? '').catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
