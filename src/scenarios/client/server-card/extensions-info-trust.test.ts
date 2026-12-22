import { describe, test, expect } from 'vitest';
import {
  InlineClientRunner,
  runClientAgainstScenario
} from '../auth/test_helpers/testClient';
import {
  createClient,
  type TrustFlaw
} from '../../../../examples/clients/typescript/server-card-trust-client';
import { getScenario, listScenarios } from '../../index';
import { testScenarioContext } from '../../../mock-server/testing';

const SCENARIO = 'sep-2127-client-extensions-info-trust';

const ALL = [
  'sep-2127-client-trust-per-remote-origin',
  'sep-2127-client-trust-substituted-origin',
  'sep-2127-client-trust-cross-origin-redirect',
  'sep-2127-client-trust-https-only',
  'sep-2127-client-trust-inline-card'
];

/** Run one client variant and return the raw checks, whatever they say. */
const INFO_CHECK = 'sep-2127-client-trust-catalog-cross-origin-card';

async function run(flaw?: TrustFlaw) {
  const scenario = getScenario(SCENARIO)!;
  const urls = await scenario.start(testScenarioContext());
  try {
    process.env.MCP_CONFORMANCE_CONTEXT = JSON.stringify({
      name: SCENARIO,
      ...urls.context
    });
    await createClient(flaw)(urls.serverUrl);
    return scenario.getChecks();
  } finally {
    await scenario.stop();
  }
}

describe('sep-2127-client-extensions-info-trust', () => {
  test('is opt-in: resolvable by name but in no suite', () => {
    expect(getScenario(SCENARIO)).toBeDefined();
    expect(listScenarios()).not.toContain(SCENARIO);
  });

  test('a client applying the per-remote same-origin rule passes', async () => {
    const checks = await runClientAgainstScenario(
      new InlineClientRunner(createClient()),
      SCENARIO,
      { expectedSuccessSlugs: ALL }
    );
    expect(checks.map((c) => c.id).sort()).toEqual([...ALL, INFO_CHECK].sort());
    const info = checks.find((c) => c.id === INFO_CHECK)!;
    expect(info.status).toBe('INFO');
    expect(String(info.details?.policy)).toMatch(/^trusted it/);
  });

  test.each<[TrustFlaw, string[]]>([
    [
      'per-card',
      [
        'sep-2127-client-trust-per-remote-origin',
        'sep-2127-client-trust-substituted-origin'
      ]
    ],
    ['template', ['sep-2127-client-trust-substituted-origin']],
    ['final-origin', ['sep-2127-client-trust-cross-origin-redirect']],
    ['any-scheme', ['sep-2127-client-trust-https-only']],
    ['inline', ['sep-2127-client-trust-inline-card']]
  ])('flaw %s fails only %j', async (flaw, failing) => {
    const checks = await run(flaw);
    const failed = checks.filter((c) => c.status === 'FAILURE');
    expect(failed.map((c) => c.id)).toEqual(failing);
    for (const c of failed) expect(c.details?.untestable).toBeUndefined();
  });

  test('a client that trusts nothing is untestable, not passing', async () => {
    const checks = (await run('never')).filter((c) => c.id !== INFO_CHECK);
    expect(checks).toHaveLength(ALL.length);
    for (const c of checks) {
      expect(c.status).toBe('FAILURE');
      expect(c.details?.untestable).toBe(true);
    }
  });
});
