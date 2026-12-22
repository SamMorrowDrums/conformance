import { request } from 'undici';
import type { RunContext } from '../../../connection';
import type { ClientScenario, ConformanceCheck } from '../../../types';
import { untestableCheck } from '../../untestable';
import { cardValidator, isObject, SERVER_CARD_MEDIA_TYPE } from './index';

const CATALOG_TYPE = 'application/ai-catalog+json';
const CATALOG_PATH = '/.well-known/ai-catalog.json';
const envelope = {
  id: 'sep-2127-ai-catalog-envelope',
  name: 'AiCatalogEnvelope',
  description: 'The AI Catalog has a version and an array of typed entries',
  specReferences: [
    {
      id: 'AI-Catalog-Structure',
      url: 'https://github.com/Agent-Card/ai-catalog/blob/579333fa30f843e7573deab9e2b2aa6b1b28f2a2/specification/ai-catalog.md#top-level-structure'
    }
  ]
};
const entries = {
  id: 'sep-2127-ai-catalog-card-entries',
  name: 'AiCatalogCardEntries',
  description:
    'Each MCP entry supplies exactly one Card URL or complete inline Card',
  specReferences: [
    {
      id: 'Server-Card-Catalog-Entries',
      url: 'https://github.com/modelcontextprotocol/ext-server-card/blob/28db12c9b4a379489d46e49bf1bd4a991f05c9b7/docs/discovery.md#server-card-entries'
    }
  ]
};

function result(
  meta: typeof envelope,
  status: ConformanceCheck['status'],
  errorMessage?: string
): ConformanceCheck {
  return { ...meta, status, timestamp: new Date().toISOString(), errorMessage };
}

export class ServerCardAiCatalogScenario implements ClientScenario {
  name = 'sep-2127-ai-catalog';
  readonly source = {
    extensionId: 'io.modelcontextprotocol/server-card'
  } as const;
  description =
    'Checks the optional well-known AI Catalog and the shape of its MCP entries. ' +
    'Run with --force; an all-skipped result does not verify catalog support. ' +
    'Advertised URLs are not fetched. Catalog media type is recommended, not graded here.';

  async run(ctx: RunContext): Promise<ConformanceCheck[]> {
    let url = new URL(CATALOG_PATH, ctx.serverUrl);
    let body: unknown;
    try {
      for (let hop = 0; ; hop++) {
        const res = await request(url, { headers: { accept: CATALOG_TYPE } });
        if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
          await res.body.dump();
          const location = res.headers.location;
          if (typeof location !== 'string' || hop === 3) {
            return this.unavailable(
              `Cannot resolve the AI Catalog redirect at ${url}`
            );
          }
          const next = new URL(location, url);
          if (next.origin !== url.origin) {
            return this.unavailable(
              'The AI Catalog redirects outside the origin under test'
            );
          }
          url = next;
          continue;
        }
        if (res.statusCode < 200 || res.statusCode >= 300) {
          await res.body.dump();
          const reason = `${url} returned HTTP ${res.statusCode}`;
          if ([400, 404, 405, 406, 410].includes(res.statusCode)) {
            return [
              result(envelope, 'SKIPPED', reason),
              result(entries, 'SKIPPED', reason)
            ];
          }
          return this.unavailable(reason);
        }
        try {
          body = await res.body.json();
        } catch (error) {
          return [
            result(
              envelope,
              'FAILURE',
              `The AI Catalog is not valid JSON: ${String(error)}`
            ),
            this.untestable(entries, 'The AI Catalog could not be decoded')
          ];
        }
        break;
      }
    } catch (error) {
      return this.unavailable(`Could not read ${url}: ${String(error)}`);
    }

    if (
      !isObject(body) ||
      typeof body.specVersion !== 'string' ||
      !/^\d+\.\d+$/.test(body.specVersion) ||
      !Array.isArray(body.entries)
    ) {
      return [
        result(
          envelope,
          'FAILURE',
          'Expected a catalog object with a Major.Minor specVersion and entries array'
        ),
        this.untestable(entries, 'The AI Catalog envelope is malformed')
      ];
    }

    const invalidEntries: number[] = [];
    const invalidCards: number[] = [];
    let cardCount = 0;
    for (const [index, entry] of body.entries.entries()) {
      if (
        !isObject(entry) ||
        typeof entry.identifier !== 'string' ||
        !entry.identifier.trim() ||
        typeof entry.type !== 'string' ||
        !entry.type.trim()
      ) {
        invalidEntries.push(index);
      }
      if (!isObject(entry) || entry.type !== SERVER_CARD_MEDIA_TYPE) continue;
      cardCount++;
      const hasUrl = 'url' in entry;
      const hasData = 'data' in entry;
      if (
        hasUrl === hasData ||
        (hasUrl &&
          (typeof entry.url !== 'string' ||
            !entry.url.trim() ||
            !URL.canParse(entry.url, url))) ||
        (hasData && !cardValidator()(entry.data))
      ) {
        invalidCards.push(index);
      }
    }

    return [
      invalidEntries.length
        ? result(
            envelope,
            'FAILURE',
            `Entries without an identifier or type: ${invalidEntries.join(', ')}`
          )
        : result(envelope, 'SUCCESS'),
      invalidCards.length
        ? result(
            entries,
            'FAILURE',
            `Invalid URL or inline Card at entry indexes: ${invalidCards.join(', ')}`
          )
        : cardCount
          ? result(entries, 'SUCCESS')
          : result(
              entries,
              'SKIPPED',
              'The catalog advertises no MCP Server Card entries'
            )
    ];
  }

  private untestable(meta: typeof envelope, reason: string): ConformanceCheck {
    return untestableCheck(
      meta.id,
      meta.name,
      meta.description,
      reason,
      meta.specReferences
    );
  }

  private unavailable(reason: string): ConformanceCheck[] {
    return [
      this.untestable(envelope, reason),
      this.untestable(entries, reason)
    ];
  }
}
