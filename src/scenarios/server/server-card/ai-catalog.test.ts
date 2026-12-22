import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { testContext } from '../../../connection/testing';
import { ServerCardAiCatalogScenario } from './ai-catalog';
import { SERVER_CARD_MEDIA_TYPE } from './index';

const card = {
  $schema:
    'https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json',
  name: 'com.example/weather',
  version: '1.0.0',
  description: 'Weather forecast'
};
const entry = {
  identifier: 'urn:air:example.com:mcp:weather',
  type: SERVER_CARD_MEDIA_TYPE
};

async function run(status: number, body: unknown) {
  const server = createServer((req, res) => {
    if (req.url !== '/.well-known/ai-catalog.json') {
      res.writeHead(500).end();
      return;
    }
    res.writeHead(status).end(JSON.stringify(body));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/mcp`;
    return await new ServerCardAiCatalogScenario().run(testContext(url));
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((error) => (error ? reject(error) : resolve()))
    );
  }
}

describe('sep-2127-ai-catalog', () => {
  it('accepts a mixed catalog with minimal hosted and inline card entries', async () => {
    const checks = await run(200, {
      specVersion: '1.0',
      entries: [
        { ...entry, url: 'https://example.com/arbitrary-card' },
        { ...entry, identifier: 'urn:air:example.com:mcp:inline', data: card },
        { identifier: 'other', type: 'text/plain', data: 'other artifact' }
      ]
    });
    expect(checks.map(({ status }) => status)).toEqual(['SUCCESS', 'SUCCESS']);
  });

  it('fails both/neither representations and rejects null inline data', async () => {
    const checks = await run(200, {
      specVersion: '0.9',
      entries: [
        { ...entry, url: '/card', data: null },
        entry,
        { ...entry, data: null }
      ]
    });
    expect(checks).toContainEqual(
      expect.objectContaining({
        id: 'sep-2127-ai-catalog-card-entries',
        status: 'FAILURE',
        errorMessage: expect.stringContaining('0, 1, 2')
      })
    );
  });

  it('does not count an absent catalog or missing MCP entries as coverage', async () => {
    const absent = await run(404, null);
    expect(absent.map(({ status }) => status)).toEqual(['SKIPPED', 'SKIPPED']);
    const unrelated = await run(200, { specVersion: '0.9', entries: [] });
    expect(unrelated.map(({ status }) => status)).toEqual([
      'SUCCESS',
      'SKIPPED'
    ]);
  });
});
