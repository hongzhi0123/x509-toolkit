const DN_DISPLAY_NAMES: Record<string, string> = {
  '2.5.4.3': 'commonName',
  '2.5.4.4': 'surname',
  '2.5.4.5': 'serialNumber',
  '2.5.4.6': 'countryName',
  '2.5.4.7': 'localityName',
  '2.5.4.8': 'stateOrProvinceName',
  '2.5.4.9': 'street',
  '2.5.4.10': 'organizationName',
  '2.5.4.11': 'organizationalUnitName',
  '2.5.4.15': 'businessCategory',
  '2.5.4.17': 'postalCode',
  '2.5.4.97': 'organizationIdentifier',
  '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionLocality',
  '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionState',
  '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionCountry',
};

export function formatDNForDisplay(dn: string): string {
  const formattedOids = dn.replace(/(^|[,/])(\s*)([0-9]+(?:\.[0-9]+)+)(?=\s*[=:])/g, (match, boundary, whitespace, oid) => {
    const name = DN_DISPLAY_NAMES[oid];
    return name ? `${boundary}${whitespace}${name}` : match;
  });
  return formattedOids.replace(/(^|[,/])(\s*)E(?=\s*[=:])/gi, '$1$2emailAddress');
}