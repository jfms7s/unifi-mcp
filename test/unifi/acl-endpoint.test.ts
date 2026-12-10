import { describe, expect, it } from 'vitest';
import type { FirewallNames } from '../../src/unifi/firewall-view.js';
import { aclEndpoint } from '../../src/unifi/security-tools.js';

const names: FirewallNames = {
  zone: () => undefined,
  network: (id) => (id === 'net-1' ? 'IoT' : id === 'net-2' ? 'Lab' : undefined),
  list: () => undefined,
};

describe('aclEndpoint', () => {
  it('reads a missing filter as any', () => {
    expect(aclEndpoint(undefined, names)).toBe('any');
    expect(aclEndpoint(null, names)).toBe('any');
  });

  it('names networks, falling back to the id for an unknown one', () => {
    expect(aclEndpoint({ type: 'NETWORK', networkIds: ['net-1', 'net-9', 'net-2'] }, names)).toBe(
      'IoT, net-9, Lab',
    );
  });

  it('lists addresses, then MACs, comma-joined', () => {
    expect(
      aclEndpoint({ type: 'IP', ipAddressesOrSubnets: ['192.0.2.1', '198.51.100.0/24'] }, names),
    ).toBe('192.0.2.1,198.51.100.0/24');
    expect(
      aclEndpoint({ type: 'MAC', macAddresses: ['02:00:00:00:00:01', '02:00:00:00:00:02'] }, names),
    ).toBe('02:00:00:00:00:01,02:00:00:00:00:02');
  });

  it('prefers networks over addresses over MACs', () => {
    expect(
      aclEndpoint(
        {
          type: 'X',
          networkIds: ['net-1'],
          ipAddressesOrSubnets: ['192.0.2.1'],
          macAddresses: ['02:00:00:00:00:01'],
        },
        names,
      ),
    ).toBe('IoT');
    expect(
      aclEndpoint(
        { type: 'X', ipAddressesOrSubnets: ['192.0.2.1'], macAddresses: ['02:00:00:00:00:01'] },
        names,
      ),
    ).toBe('192.0.2.1');
  });

  it('falls back to the lowercased type, treating null lists as absent', () => {
    expect(
      aclEndpoint(
        { type: 'ANY_CLIENT', networkIds: null, ipAddressesOrSubnets: null, macAddresses: null },
        names,
      ),
    ).toBe('any_client');
  });

  it('keeps an empty network list as an empty string', () => {
    expect(aclEndpoint({ type: 'NETWORK', networkIds: [] }, names)).toBe('');
  });

  it('appends ports only when there are some', () => {
    expect(
      aclEndpoint(
        { type: 'IP', ipAddressesOrSubnets: ['192.0.2.1'], portFilter: [53, 443] },
        names,
      ),
    ).toBe('192.0.2.1 port 53,443');
    expect(
      aclEndpoint({ type: 'IP', ipAddressesOrSubnets: ['192.0.2.1'], portFilter: [] }, names),
    ).toBe('192.0.2.1');
    expect(
      aclEndpoint({ type: 'IP', ipAddressesOrSubnets: ['192.0.2.1'], portFilter: null }, names),
    ).toBe('192.0.2.1');
  });
});
