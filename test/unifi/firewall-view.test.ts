import { describe, expect, it } from 'vitest';
import { dnsRecord, groupPolicies } from '../../src/unifi/firewall-view.js';

const base = {
  name: 'p',
  enabled: true,
  action: { type: 'ALLOW', allowReturnTraffic: false },
  source: { zoneId: 'a' },
  destination: { zoneId: 'b' },
  ipProtocolScope: { ipVersion: 'IPV4' },
  loggingEnabled: false,
  metadata: { origin: 'USER_DEFINED' },
};

describe('groupPolicies collapses only truly identical rules (M7)', () => {
  it('the same rule in another zone pair collapses', () => {
    expect(groupPolicies([base, { ...base, source: { zoneId: 'c' } }])).toHaveLength(1);
  });

  it.each([
    ['schedule', { schedule: { mode: 'EVERY_DAY' } }],
    ['description', { description: 'other' }],
    ['ipsecFilter', { ipsecFilter: 'MATCH_ENCRYPTED' }],
    ['allowReturnTraffic', { action: { type: 'ALLOW', allowReturnTraffic: true } }],
    ['loggingEnabled', { loggingEnabled: true }],
  ])('a different %s keeps them apart', (_, change) => {
    expect(groupPolicies([base, { ...base, source: { zoneId: 'c' }, ...change }])).toHaveLength(2);
  });
});

describe('dnsRecord', () => {
  it.each([
    [
      { type: 'A_RECORD', domain: 'nas.home.arpa', ipv4Address: '192.0.2.3' },
      'A_RECORD nas.home.arpa → 192.0.2.3',
    ],
    [
      { type: 'CNAME_RECORD', domain: 'a.home.arpa', targetDomain: 'b.home.arpa' },
      'CNAME_RECORD a.home.arpa → b.home.arpa',
    ],
    [
      { type: 'FORWARD_DOMAIN', domain: 'x.test', ipAddress: '192.0.2.9' },
      'FORWARD_DOMAIN x.test → 192.0.2.9',
    ],
    [{ type: 'A_RECORD', domain: 'nas.home.arpa' }, 'A_RECORD nas.home.arpa'],
    [{ type: 'UNKNOWN', domain: 'x.test' }, 'UNKNOWN x.test'],
    [{}, '? ?'],
  ])('%j', (d, text) => {
    expect(dnsRecord(d)).toBe(text);
  });
});
