import { describe, expect, it } from 'vitest';
import { aclTarget } from '../../../src/unifi/write-tools/acl.js';

const NET_A = '02000000-0000-4000-8000-00000000000a';
const NET_B = '02000000-0000-4000-8000-00000000000b';
const NET_GONE = '02000000-0000-4000-8000-0000000000ff';
const KNOWN = new Set([NET_A, NET_B]);

const empty = {
  kind: 'policy',
  sourceNetworkIds: [] as string[],
  destNetworkIds: [] as string[],
  sourceAddresses: [] as string[],
  destAddresses: [] as string[],
  unplaced: [] as string[],
};
const target = (over: Partial<typeof empty>) => ({ ...empty, ...over });

const openSource = "the ACL rule's source, which is not limited to networks or addresses,";
const openDest = "the ACL rule's destination, which is not limited to networks or addresses,";
const gone = (label: string, id: string) =>
  `the ACL rule's ${label} network ${id}, which the console does not have,`;

describe('aclTarget', () => {
  it('places NETWORKS endpoints by network on each side', () => {
    expect(
      aclTarget(
        {
          sourceFilter: { type: 'NETWORKS', networkIds: [NET_A] },
          destinationFilter: { type: 'NETWORKS', networkIds: [NET_B, NET_A] },
        },
        KNOWN,
      ),
    ).toEqual(target({ sourceNetworkIds: [NET_A], destNetworkIds: [NET_B, NET_A] }));
  });

  it('places every network when the known set is not given', () => {
    expect(
      aclTarget({
        sourceFilter: { type: 'NETWORKS', networkIds: [NET_GONE] },
        destinationFilter: { type: 'NETWORKS', networkIds: [NET_A] },
      }),
    ).toEqual(target({ sourceNetworkIds: [NET_GONE], destNetworkIds: [NET_A] }));
  });

  it('reports a network the console does not have as unplaced, keeping the known ones', () => {
    expect(
      aclTarget(
        {
          sourceFilter: { type: 'NETWORKS', networkIds: [NET_GONE, NET_A] },
          destinationFilter: { type: 'NETWORKS', networkIds: [NET_GONE] },
        },
        KNOWN,
      ),
    ).toEqual(
      target({
        sourceNetworkIds: [NET_A],
        unplaced: [gone('source', NET_GONE), gone('destination', NET_GONE)],
      }),
    );
  });

  it('places IP_ADDRESSES_OR_SUBNETS endpoints by address', () => {
    expect(
      aclTarget(
        {
          sourceFilter: {
            type: 'IP_ADDRESSES_OR_SUBNETS',
            ipAddressesOrSubnets: ['192.0.2.1', '198.51.100.0/24'],
          },
          destinationFilter: {
            type: 'IP_ADDRESSES_OR_SUBNETS',
            ipAddressesOrSubnets: ['203.0.113.5'],
          },
        },
        KNOWN,
      ),
    ).toEqual(
      target({
        sourceAddresses: ['192.0.2.1', '198.51.100.0/24'],
        destAddresses: ['203.0.113.5'],
      }),
    );
  });

  it('leaves a missing, null, ports-only or malformed endpoint unplaced', () => {
    expect(aclTarget({}, KNOWN)).toEqual(target({ unplaced: [openSource, openDest] }));
    expect(aclTarget({ sourceFilter: null, destinationFilter: 'nope' }, KNOWN)).toEqual(
      target({ unplaced: [openSource, openDest] }),
    );
    expect(
      aclTarget({ sourceFilter: { type: 'PORTS', portFilter: [22] } }, KNOWN).unplaced,
    ).toEqual([
      "the ACL rule's source (PORTS), which is not limited to networks or addresses,",
      openDest,
    ]);
  });

  it('leaves an endpoint with an empty or null list unplaced, naming its type', () => {
    expect(
      aclTarget(
        {
          sourceFilter: { type: 'NETWORKS', networkIds: [] },
          destinationFilter: { type: 'IP_ADDRESSES_OR_SUBNETS', ipAddressesOrSubnets: null },
        },
        KNOWN,
      ).unplaced,
    ).toEqual([
      "the ACL rule's source (NETWORKS), which is not limited to networks or addresses,",
      "the ACL rule's destination (IP_ADDRESSES_OR_SUBNETS), which is not limited to networks or addresses,",
    ]);
  });

  it('does not let a NETWORKS endpoint carry addresses, or the reverse', () => {
    expect(
      aclTarget(
        {
          sourceFilter: { type: 'NETWORKS', ipAddressesOrSubnets: ['192.0.2.1'] },
          destinationFilter: { type: 'IP_ADDRESSES_OR_SUBNETS', networkIds: [NET_A] },
        },
        KNOWN,
      ),
    ).toEqual(
      target({
        unplaced: [
          "the ACL rule's source (NETWORKS), which is not limited to networks or addresses,",
          "the ACL rule's destination (IP_ADDRESSES_OR_SUBNETS), which is not limited to networks or addresses,",
        ],
      }),
    );
  });

  describe('a MAC rule', () => {
    it('is placed on its networkIdFilter, on both sides', () => {
      expect(aclTarget({ type: 'MAC', networkIdFilter: NET_A }, KNOWN)).toEqual(
        target({ sourceNetworkIds: [NET_A], destNetworkIds: [NET_A] }),
      );
    });

    it('is placed on any networkIdFilter when the known set is not given', () => {
      expect(aclTarget({ type: 'MAC', networkIdFilter: NET_GONE })).toEqual(
        target({ sourceNetworkIds: [NET_GONE], destNetworkIds: [NET_GONE] }),
      );
    });

    it('is unplaced on a network the console does not have, on both sides', () => {
      expect(aclTarget({ type: 'MAC', networkIdFilter: NET_GONE }, KNOWN)).toEqual(
        target({ unplaced: [gone('source', NET_GONE), gone('destination', NET_GONE)] }),
      );
    });

    it('is unplaced without a string networkIdFilter', () => {
      expect(aclTarget({ type: 'MAC' }, KNOWN).unplaced).toEqual([openSource, openDest]);
      expect(aclTarget({ type: 'MAC', networkIdFilter: 7 }, KNOWN).unplaced).toEqual([
        openSource,
        openDest,
      ]);
    });

    it('still places a NETWORKS or address endpoint before its networkIdFilter', () => {
      expect(
        aclTarget(
          {
            type: 'MAC',
            networkIdFilter: NET_B,
            sourceFilter: { type: 'NETWORKS', networkIds: [NET_A] },
            destinationFilter: {
              type: 'IP_ADDRESSES_OR_SUBNETS',
              ipAddressesOrSubnets: ['192.0.2.9'],
            },
          },
          KNOWN,
        ),
      ).toEqual(target({ sourceNetworkIds: [NET_A], destAddresses: ['192.0.2.9'] }));
    });

    it('uses its networkIdFilter for an endpoint that has no list, naming nothing about the type', () => {
      expect(
        aclTarget(
          {
            type: 'MAC',
            networkIdFilter: NET_B,
            sourceFilter: { type: 'PORTS', portFilter: [22] },
          },
          KNOWN,
        ),
      ).toEqual(target({ sourceNetworkIds: [NET_B], destNetworkIds: [NET_B] }));
    });
  });

  it('ignores networkIdFilter on an IPV4 rule', () => {
    expect(aclTarget({ type: 'IPV4', networkIdFilter: NET_A }, KNOWN).unplaced).toEqual([
      openSource,
      openDest,
    ]);
  });
});
