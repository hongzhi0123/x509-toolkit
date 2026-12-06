import { derOid, derStr, derTLV } from '../utils/derUtils';

const CPS_QUALIFIER_OID = '1.3.6.1.5.5.7.2.1';

const POLICY_NAMES: Record<string, string> = {
  '2.5.29.32.0': 'Any Policy',
};

function readTlv(data: Uint8Array, offset: number): { tag: number; value: Uint8Array; next: number } {
  if (offset >= data.length) throw new Error('Missing DER value');
  const tlv = derTLV(data, offset);
  if (tlv.end > data.length) throw new Error('Truncated DER value');
  return { tag: tlv.tag, value: tlv.val, next: tlv.end };
}

function formatPolicy(policyOid: string, qualifiers: Uint8Array | undefined): string[] {
  const policyName = POLICY_NAMES[policyOid];
  const lines = [`Policy: ${policyName ? `${policyName} (${policyOid})` : policyOid}`];
  if (!qualifiers) return lines;

  let offset = 0;
  while (offset < qualifiers.length) {
    const qualifier = readTlv(qualifiers, offset);
    offset = qualifier.next;
    if (qualifier.tag !== 0x30) throw new Error('Invalid policy qualifier');

    const qualifierOid = readTlv(qualifier.value, 0);
    if (qualifierOid.tag !== 0x06) throw new Error('Invalid policy qualifier OID');
    const oid = derOid(qualifierOid.value);
    const qualifierValue = readTlv(qualifier.value, qualifierOid.next);

    if (oid === CPS_QUALIFIER_OID && qualifierValue.tag === 0x16) {
      lines.push(`  CPS: ${derStr(qualifierValue.value)}`);
    } else {
      lines.push(`  Qualifier: ${oid}`);
    }
  }
  return lines;
}

/** Decode the DER value of the X.509 Certificate Policies extension. */
export function parseCertificatePolicies(rawData: ArrayBuffer | Uint8Array): string {
  let data = rawData instanceof Uint8Array ? rawData : new Uint8Array(rawData);
  let outer = readTlv(data, 0);
  if (outer.tag === 0x30) {
    const first = readTlv(outer.value, 0);
    if (first.tag === 0x06) {
      const second = readTlv(outer.value, first.next);
      const value = second.tag === 0x01 ? readTlv(outer.value, second.next) : second;
      if (value.tag === 0x04) {
        data = value.value;
        outer = readTlv(data, 0);
      }
    }
  }
  if (outer.tag === 0x04) {
    data = outer.value;
    outer = readTlv(data, 0);
  }
  if (outer.tag !== 0x30 || outer.next !== data.length) throw new Error('Invalid certificate policies');

  const lines: string[] = [];
  let offset = 0;
  while (offset < outer.value.length) {
    const policyInfo = readTlv(outer.value, offset);
    offset = policyInfo.next;
    if (policyInfo.tag !== 0x30) throw new Error('Invalid policy information');

    const policyOid = readTlv(policyInfo.value, 0);
    if (policyOid.tag !== 0x06) throw new Error('Invalid policy OID');
    const qualifiers = policyOid.next < policyInfo.value.length
      ? readTlv(policyInfo.value, policyOid.next)
      : undefined;
    if (qualifiers && qualifiers.tag !== 0x30) throw new Error('Invalid policy qualifiers');
    lines.push(...formatPolicy(derOid(policyOid.value), qualifiers?.value));
  }

  if (lines.length === 0) throw new Error('Certificate policies is empty');
  return lines.join('\n');
}