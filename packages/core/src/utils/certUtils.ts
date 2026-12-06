
import type { DistinguishedName } from '../types/types';
import { DN_ATTR_NAMES } from '../types/oidMaps';

export function hexColons(hex: string): string {
  const padded = hex.length % 2 === 0 ? hex : '0' + hex;
  return (padded.match(/.{1,2}/g) ?? [padded]).join(':').toUpperCase();
}

export function bufToHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join(':');
}

export function parseDNString(dn: string): DistinguishedName {
  const result: DistinguishedName = { raw: dn };
  // Walk attribute=value pairs; commas inside quotes or after backslash are escaped
  const pairs = dn.split(/,(?![^,]*\\)/);
  for (const pair of pairs) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx < 0) continue;
    const key = pair.slice(0, eqIdx).trim().toUpperCase();
    const val = pair.slice(eqIdx + 1).trim();
    switch (key) {
      case 'CN':           result.commonName = val; break;
      case 'O':            result.organization = val; break;
      case 'OU':           result.organizationalUnit = val; break;
      case 'C':            result.country = val; break;
      case 'ST':
      case 'S':            result.state = val; break;
      case 'L':            result.locality = val; break;
      case 'E':
      case 'EMAILADDRESS': result.email = val; break;
      case 'DC':           result.domainComponent = val; break;
      case 'UID':          result.userId = val; break;
      case 'ORGANIZATIONIDENTIFIER': result.organizationIdentifier = val; break;
      default:
        // If the key is an OID, map to human-readable name if known
        if (DN_ATTR_NAMES[key]) {
          // Convert to camelCase for property name
          const prop = DN_ATTR_NAMES[key].replace(/[^a-zA-Z0-9]+(.)/g, (_, chr) => chr.toUpperCase()).replace(/^[A-Z]/, c => c.toLowerCase());
          (result as any)[prop] = val;
        }
        break;
    }
  }
  return result;
}

export function formatDNForDisplay(dn: string): string {
  const names: Record<string, string> = {
    '2.5.4.5': 'serialNumber',
    '2.5.4.9': 'street',
    '2.5.4.15': 'businessCategory',
    '2.5.4.17': 'postalCode',
    '2.5.4.97': 'organizationIdentifier',
    '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionLocality',
    '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionState',
    '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionCountry',
  };
  const formattedOids = dn.replace(/(^|[,/])(\s*)([0-9]+(?:\.[0-9]+)+)(?=\s*[=:])/g, (match, boundary, whitespace, oid) => {
    const name = names[oid];
    return name ? `${boundary}${whitespace}${name}` : match;
  });
  return formattedOids.replace(/(^|[,/])(\s*)E(?=\s*[=:])/gi, '$1$2emailAddress');
}
