import { render, fireEvent } from '@testing-library/svelte';
import { describe, it, expect, vi } from 'vitest';
import ValidityIndicator from '../lib/ValidityIndicator.svelte';
import FieldRow from '../lib/FieldRow.svelte';
import DistinguishedNameSection from '../lib/DistinguishedNameSection.svelte';
import PublicKeySection from '../lib/PublicKeySection.svelte';
import RawPemDisplay from '../lib/RawPemDisplay.svelte';
import RawPemDisplayHost from './fixtures/RawPemDisplayHost.svelte';
import SummaryBar from '../lib/SummaryBar.svelte';
import KeyDivider from '../lib/KeyDivider.svelte';
import HexValue from '../lib/HexValue.svelte';
import SectionCard from '../lib/SectionCard.svelte';
import Fingerprints from '../lib/Fingerprints.svelte';
import InputDialog from '../lib/InputDialog.svelte';
import OpenSslLikeTextView from '../lib/OpenSslLikeTextView.svelte';
import type { Validity, Fingerprints as FP } from '../types';

// ---------------------------------------------------------------------------
// ValidityIndicator
// ---------------------------------------------------------------------------
describe('ValidityIndicator', () => {
  function validity(overrides: Partial<Validity>): Validity {
    return {
      notBefore: '2024-01-01T00:00:00Z',
      notAfter: '2025-01-01T00:00:00Z',
      isExpired: false,
      daysRemaining: 365,
      ...overrides,
    };
  }

  it('shows ✓ and "valid" class when certificate is healthy', () => {
    const { container, getByText } = render(ValidityIndicator, {
      props: { validity: validity({ daysRemaining: 365 }) },
    });
    expect(getByText('✓')).toBeInTheDocument();
    expect(container.querySelector('.vi-valid')).toBeInTheDocument();
  });

  it('shows ⚠ and "warning" class when 15 days remain', () => {
    const { container, getByText } = render(ValidityIndicator, {
      props: { validity: validity({ daysRemaining: 15 }) },
    });
    expect(getByText('⚠')).toBeInTheDocument();
    expect(container.querySelector('.vi-warning')).toBeInTheDocument();
  });

  it('shows ⚠ and "critical" class when 3 days remain', () => {
    const { container, getByText } = render(ValidityIndicator, {
      props: { validity: validity({ daysRemaining: 3 }) },
    });
    expect(getByText('⚠')).toBeInTheDocument();
    expect(container.querySelector('.vi-critical')).toBeInTheDocument();
  });

  it('shows ✗ and "expired" class when certificate is expired', () => {
    const { container, getByText } = render(ValidityIndicator, {
      props: { validity: validity({ isExpired: true, daysRemaining: -10 }) },
    });
    expect(getByText('✗')).toBeInTheDocument();
    expect(container.querySelector('.vi-expired')).toBeInTheDocument();
  });

  it('label says "Expires today!" when daysRemaining is 0', () => {
    const { getByText } = render(ValidityIndicator, {
      props: { validity: validity({ daysRemaining: 0 }) },
    });
    expect(getByText('Expires today!')).toBeInTheDocument();
  });

  it('label includes day count when expired', () => {
    const { getByText } = render(ValidityIndicator, {
      props: { validity: validity({ isExpired: true, daysRemaining: -5 }) },
    });
    expect(getByText(/Expired 5 day\(s\) ago/)).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// FieldRow
// ---------------------------------------------------------------------------
describe('FieldRow', () => {
  it('renders label and value', () => {
    const { getByText } = render(FieldRow, {
      props: { label: 'Common Name', value: 'example.com' },
    });
    expect(getByText('Common Name')).toBeInTheDocument();
    expect(getByText('example.com')).toBeInTheDocument();
  });

  it('does not render copy button when copyable is false', () => {
    const { queryByTitle } = render(FieldRow, {
      props: { label: 'L', value: 'v', copyable: false },
    });
    expect(queryByTitle('Copy')).not.toBeInTheDocument();
  });

  it('renders copy button when copyable is true', () => {
    const { getByTitle } = render(FieldRow, {
      props: { label: 'L', value: 'v', copyable: true },
    });
    expect(getByTitle('Copy')).toBeInTheDocument();
  });

  it('dispatches copy event when copy button clicked', async () => {
    const { getByTitle, component } = render(FieldRow, {
      props: { label: 'L', value: 'v', copyable: true },
    });
    const handler = vi.fn();
    component.$on('copy', handler);
    await fireEvent.click(getByTitle('Copy'));
    expect(handler).toHaveBeenCalledOnce();
  });

  it('applies mono class when mono prop is true', () => {
    const { container } = render(FieldRow, {
      props: { label: 'L', value: 'v', mono: true },
    });
    expect(container.querySelector('.fv.mono')).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// DistinguishedNameSection
// ---------------------------------------------------------------------------
describe('DistinguishedNameSection', () => {
  it('renders fields and a formatted raw DN', () => {
    const { getByText } = render(DistinguishedNameSection, {
      props: {
        title: 'Subject',
        icon: '👤',
        fields: [{ label: 'Common Name', value: 'example.com' }],
        rawDn: '2.5.4.3=example.com,O=Example',
      },
    });

    expect(getByText('Subject')).toBeInTheDocument();
    expect(getByText('Common Name')).toBeInTheDocument();
    expect(getByText('example.com')).toBeInTheDocument();
    expect(getByText('commonName=example.com,O=Example')).toBeInTheDocument();
  });

  it('forwards the original field and raw DN values from copy events', async () => {
    const { getAllByTitle, component } = render(DistinguishedNameSection, {
      props: {
        fields: [{ label: 'Common Name', value: 'example.com' }],
        rawDn: '2.5.4.3=example.com',
      },
    });
    const handler = vi.fn();
    component.$on('copy', handler);

    await fireEvent.click(getAllByTitle('Copy')[0]);
    expect(handler.mock.calls[0][0].detail).toBe('example.com');

    await fireEvent.click(getAllByTitle('Copy')[1]);
    expect(handler.mock.calls[1][0].detail).toBe('2.5.4.3=example.com');
  });

  it('omits optional fields and supports a custom raw DN label', () => {
    const { queryByText, getByText } = render(DistinguishedNameSection, {
      props: {
        fields: [{ label: 'Organization', value: 'Example' }],
        rawDn: 'CN=example.com',
        rawDnLabel: 'DN (raw)',
      },
    });

    expect(queryByText('Common Name')).not.toBeInTheDocument();
    expect(getByText('DN (raw)')).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// PublicKeySection
// ---------------------------------------------------------------------------
describe('PublicKeySection', () => {
  it('renders the common public-key fields and expandable modulus', async () => {
    const { getByText, getByTitle, queryByText } = render(PublicKeySection, {
      props: {
        publicKey: {
          algorithm: 'RSA',
          keySize: 2048,
          namedCurve: undefined,
          modulus: 'C0FFEE',
          spki: '',
          spkiPem: '',
        },
      },
    });

    expect(getByText('Algorithm')).toBeInTheDocument();
    expect(getByText('RSA')).toBeInTheDocument();
    expect(getByText('2048 bits')).toBeInTheDocument();
    expect(getByText('Modulus')).toBeInTheDocument();
    expect(getByTitle('Copy modulus')).toBeInTheDocument();
    expect(queryByText('00:c0:ff:ee')).not.toBeInTheDocument();
    await fireEvent.click(getByText('Modulus'));
    expect(getByText('00:c0:ff:ee')).toBeVisible();
  });

  it('omits optional fields and forwards copy events', async () => {
    const { queryByText } = render(PublicKeySection, {
      props: {
        publicKey: {
          algorithm: 'EC',
          spki: '',
          spkiPem: '',
        },
      },
    });
    expect(queryByText('Key Size')).not.toBeInTheDocument();
    expect(queryByText('Named Curve')).not.toBeInTheDocument();
    expect(queryByText('Modulus')).not.toBeInTheDocument();

    const withModulus = render(PublicKeySection, {
      props: {
        publicKey: { algorithm: 'RSA', modulus: 'C0FFEE', spki: '', spkiPem: '' },
      },
    });
    const handler = vi.fn();
    withModulus.component.$on('copy', handler);
    await fireEvent.click(withModulus.getByTitle('Copy modulus'));
    expect(handler.mock.calls[0][0].detail).toBe('00:c0:ff:ee');
  });
});

// ---------------------------------------------------------------------------
// RawPemDisplay
// ---------------------------------------------------------------------------
describe('RawPemDisplay', () => {
  it('renders PEM text in a preformatted block', () => {
    const pem = '-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----';
    const { container } = render(RawPemDisplay, { props: { pem } });

    expect(container.querySelector('pre')?.textContent).toBe(pem);
  });

  it('renders actions through the named slot', () => {
    const { getByTitle } = render(RawPemDisplayHost, { props: { pem: 'test' } });

    expect(getByTitle('Test action')).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// SummaryBar
// ---------------------------------------------------------------------------
describe('SummaryBar', () => {
  it('renders normalized metric labels and values', () => {
    const { getByText } = render(SummaryBar, {
      props: {
        metrics: [
          { label: 'Algorithm', value: 'RSA' },
          { label: 'Extensions', value: '5 (1 critical)' },
        ],
      },
    });

    expect(getByText('Algorithm')).toBeInTheDocument();
    expect(getByText('RSA')).toBeInTheDocument();
    expect(getByText('Extensions')).toBeInTheDocument();
    expect(getByText('5 (1 critical)')).toBeInTheDocument();
  });

  it('omits metrics the parent does not provide and supports warning tone', () => {
    const { container, queryByText } = render(SummaryBar, {
      props: {
        metrics: [{ label: 'Algorithm', value: 'EC' }],
        tone: 'warning',
      },
    });

    expect(queryByText('Key Size')).not.toBeInTheDocument();
    expect(container.querySelector('.summary-bar-warning')).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// KeyDivider
// ---------------------------------------------------------------------------
describe('KeyDivider', () => {
  it('renders the private-key divider label', () => {
    const { container, getByText } = render(KeyDivider);

    expect(getByText('🗝️ Private Key')).toBeInTheDocument();
    expect(container.querySelector('.key-divider')).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// HexValue
// ---------------------------------------------------------------------------
describe('HexValue', () => {
  const SHORT = 'AA:BB:CC:DD';
  const LONG = Array.from({ length: 30 }, (_, i) => i.toString(16).padStart(2, '0').toUpperCase()).join(':');

  it('displays byte count', () => {
    const { getByText } = render(HexValue, { props: { value: SHORT } });
    expect(getByText('4 bytes')).toBeInTheDocument();
  });

  it('shows copy button', () => {
    const { getByTitle } = render(HexValue, { props: { value: SHORT } });
    expect(getByTitle('Copy hex')).toBeInTheDocument();
  });

  it('dispatches copy event when copy button clicked', async () => {
    const { getByTitle, component } = render(HexValue, { props: { value: SHORT } });
    const handler = vi.fn();
    component.$on('copy', handler);
    await fireEvent.click(getByTitle('Copy hex'));
    expect(handler).toHaveBeenCalledOnce();
  });

  it('does not show expand button for short values', () => {
    const { queryByText } = render(HexValue, { props: { value: SHORT } });
    expect(queryByText(/Show all/)).not.toBeInTheDocument();
  });

  it('shows expand button for long values', () => {
    const { getByText } = render(HexValue, { props: { value: LONG } });
    expect(getByText(`Show all 30 bytes`)).toBeInTheDocument();
  });

  it('expands to show all bytes when expand button clicked', async () => {
    const { getByText } = render(HexValue, { props: { value: LONG } });
    await fireEvent.click(getByText(`Show all 30 bytes`));
    expect(getByText('Show less')).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// SectionCard
// ---------------------------------------------------------------------------
describe('SectionCard', () => {
  it('renders the title', () => {
    const { getByText } = render(SectionCard, { props: { title: 'Subject' } });
    expect(getByText('Subject')).toBeInTheDocument();
  });

  it('is expanded by default', () => {
    const { getByRole } = render(SectionCard, { props: { title: 'T' } });
    expect(getByRole('button')).toHaveAttribute('aria-expanded', 'true');
  });

  it('starts collapsed when collapsed prop is true', () => {
    const { getByRole } = render(SectionCard, {
      props: { title: 'T', collapsed: true },
    });
    expect(getByRole('button')).toHaveAttribute('aria-expanded', 'false');
  });

  it('toggles open/closed when header is clicked', async () => {
    const { getByRole } = render(SectionCard, { props: { title: 'T' } });
    const btn = getByRole('button');
    expect(btn).toHaveAttribute('aria-expanded', 'true');
    await fireEvent.click(btn);
    expect(btn).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(btn);
    expect(btn).toHaveAttribute('aria-expanded', 'true');
  });

  it('renders icon when icon prop is supplied', () => {
    const { getByText } = render(SectionCard, { props: { title: 'T', icon: '🔑' } });
    expect(getByText('🔑')).toBeInTheDocument();
  });
});

// ---------------------------------------------------------------------------
// Fingerprints
// ---------------------------------------------------------------------------
describe('Fingerprints', () => {
  const fps: FP = {
    sha1: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD',
    sha256: '00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF',
  };

  it('renders SHA-1 and SHA-256 labels', () => {
    const { getByText } = render(Fingerprints, { props: { fingerprints: fps } });
    expect(getByText('SHA-1')).toBeInTheDocument();
    expect(getByText('SHA-256')).toBeInTheDocument();
  });

  it('renders both fingerprint values', () => {
    const { getByText } = render(Fingerprints, { props: { fingerprints: fps } });
    expect(getByText(fps.sha1)).toBeInTheDocument();
    expect(getByText(fps.sha256)).toBeInTheDocument();
  });

  it('shows SHA-1 weak warning', () => {
    const { getByText } = render(Fingerprints, { props: { fingerprints: fps } });
    expect(getByText('⚠ weak')).toBeInTheDocument();
  });

  it('dispatches copy event with sha1 value', async () => {
    const { getAllByTitle, component } = render(Fingerprints, { props: { fingerprints: fps } });
    const handler = vi.fn();
    component.$on('copy', handler);
    await fireEvent.click(getAllByTitle('Copy SHA-1')[0]);
    expect(handler).toHaveBeenCalledOnce();
    expect(handler.mock.calls[0][0].detail).toBe(fps.sha1);
  });

  it('dispatches copy event with sha256 value', async () => {
    const { getAllByTitle, component } = render(Fingerprints, { props: { fingerprints: fps } });
    const handler = vi.fn();
    component.$on('copy', handler);
    await fireEvent.click(getAllByTitle('Copy SHA-256')[0]);
    expect(handler).toHaveBeenCalledOnce();
    expect(handler.mock.calls[0][0].detail).toBe(fps.sha256);
  });
});

// ---------------------------------------------------------------------------
// InputDialog
// ---------------------------------------------------------------------------
describe('InputDialog', () => {
  const baseFields = [
    { id: 'name', label: 'Name', required: true, value: '' },
    { id: 'days', label: 'Days', type: 'number' as const, value: '365' },
  ];

  it('renders as an open modal dialog with title and description', () => {
    const { getByRole, getByText } = render(InputDialog, {
      props: {
        title: 'Create Output File',
        description: 'Provide values to continue.',
        fields: baseFields,
      },
    });

    expect(getByRole('dialog')).toBeInTheDocument();
    expect(getByText('Create Output File')).toBeInTheDocument();
    expect(getByText('Provide values to continue.')).toBeInTheDocument();
  });

  it('dispatches confirm with values on submit', async () => {
    const { getByLabelText, getByText, component } = render(InputDialog, {
      props: {
        title: 'Create Output File',
        fields: baseFields,
        confirmLabel: 'Save',
      },
    });

    const handler = vi.fn();
    component.$on('confirm', handler);

    await fireEvent.input(getByLabelText('Name *'), { target: { value: 'bundle.p12' } });
    await fireEvent.click(getByText('Save'));

    expect(handler).toHaveBeenCalledOnce();
    expect(handler.mock.calls[0][0].detail).toEqual({ name: 'bundle.p12', days: '365' });
  });

  it('dispatches cancel when cancel button is clicked', async () => {
    const { getByText, component } = render(InputDialog, {
      props: {
        title: 'Create Output File',
        fields: baseFields,
        cancelLabel: 'Abort',
      },
    });

    const handler = vi.fn();
    component.$on('cancel', handler);

    await fireEvent.click(getByText('Abort'));
    expect(handler).toHaveBeenCalledOnce();
  });

  it('shows required field error after submit attempt and blocks confirmation', async () => {
    const { getByText, component, findByText } = render(InputDialog, {
      props: {
        title: 'Create Output File',
        fields: baseFields,
      },
    });

    const handler = vi.fn();
    component.$on('confirm', handler);

    await fireEvent.click(getByText('OK'));

    expect(await findByText('Name is required.')).toBeInTheDocument();
    expect(handler).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// OpenSslLikeTextView
// ---------------------------------------------------------------------------
describe('OpenSslLikeTextView', () => {
  it('renders a certificate as openssl-style text', () => {
    const { getByTestId } = render(OpenSslLikeTextView, {
      props: {
        cert: {
          version: 3,
          serialNumber: '01',
          subject: { raw: 'CN=cert.example.com', commonName: 'cert.example.com' },
          issuer: { raw: 'CN=cert.example.com', commonName: 'cert.example.com' },
          validity: {
            notBefore: '2024-01-01T00:00:00Z',
            notAfter: '2030-01-01T00:00:00Z',
            isExpired: false,
            daysRemaining: 100,
          },
          publicKey: { algorithm: 'RSA', keySize: 2048, modulus: 'A2:15:B1:F8', publicExponent: '01:00:01', spki: 'AA:BB', spkiPem: '-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----' },
          signature: { algorithm: 'SHA256-RSA', value: 'AA:BB' },
          extensions: [],
          fingerprints: { sha1: 'AA:BB', sha256: 'CC:DD' },
          raw: '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----',
          isCA: false,
          isSelfSigned: true,
        },
      },
    });

    const text = getByTestId('openssl-like-view').textContent ?? '';
    expect(text).toContain('Certificate:');
    expect(text).toContain('Subject: CN=cert.example.com');
    expect(text).toContain('Modulus:');
    expect(text).toContain('00:a2:15:b1:f8');
    expect(text).toContain('Exponent: 65537 (0x10001)');
    expect(text).toContain('Certificate PEM');
  });

  it('formats SKI and AKI key identifiers as uppercase colon-separated hex', () => {
    const { getByTestId } = render(OpenSslLikeTextView, {
      props: {
        cert: {
          version: 3,
          serialNumber: '01',
          subject: { raw: 'CN=cert.example.com' },
          issuer: { raw: 'CN=issuer.example.com' },
          validity: {
            notBefore: '2024-01-01T00:00:00Z',
            notAfter: '2030-01-01T00:00:00Z',
            isExpired: false,
            daysRemaining: 100,
          },
          publicKey: { algorithm: 'RSA', keySize: 2048, spki: 'AA:BB', spkiPem: '-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----' },
          signature: { algorithm: 'SHA256-RSA', value: 'AA:BB' },
          extensions: [
            { oid: '2.5.29.14', name: 'Subject Key Identifier', critical: false, value: 'a215b1f8c965b2ddbafd2ea1e72e1d69539dfc2d', raw: '' },
            { oid: '2.5.29.35', name: 'Authority Key Identifier', critical: false, value: 'Key ID: a215b1f8c965b2ddbafd2ea1e72e1d69539dfc2d\nSerial: 01', raw: '' },
          ],
          fingerprints: { sha1: 'AA:BB', sha256: 'CC:DD' },
          raw: '-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----',
          isCA: false,
          isSelfSigned: false,
        },
      },
    });

    const text = getByTestId('openssl-like-view').textContent ?? '';
    expect(text).toContain('A2:15:B1:F8:C9:65:B2:DD:BA:FD:2E:A1:E7:2E:1D:69:53:9D:FC:2D');
    expect(text).toContain('Serial: 01');
  });

  it('renders a CSR with subject, public key info and signature algorithm', () => {
    const { getByTestId } = render(OpenSslLikeTextView, {
      props: {
        csr: {
          subject: { raw: 'CN=csr.example.com', commonName: 'csr.example.com' },
          publicKey: { algorithm: 'RSA', keySize: 2048, spki: 'AA:BB', spkiPem: '-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----' },
          signature: { algorithm: 'SHA256-RSA', value: '01:02:03' },
          signatureAlgorithm: 'SHA256-RSA',
          extensions: [],
          raw: '-----BEGIN CERTIFICATE REQUEST-----\nAA==\n-----END CERTIFICATE REQUEST-----',
        },
      },
    });

    const text = getByTestId('openssl-like-view').textContent ?? '';
    expect(text).toContain('Certificate Request:');
    expect(text).toContain('Subject: CN=csr.example.com');
    expect(text).toContain('Subject Public Key Info:');
    expect(text).toContain('Signature Algorithm: SHA256-RSA');
    expect(text).toContain('Certificate Request (PKCS#10) PEM');
  });

  it('renders an RSA private key with modulus and exponent', () => {
    const { getByTestId } = render(OpenSslLikeTextView, {
      props: {
        keyData: {
          kind: 'private' as const,
          algorithm: 'RSA',
          keySize: 2048,
          keyId: 'AA:BB:CC',
          modulus: 'C0:FF:EE',
          publicExponent: '01:00:01',
          isEncrypted: false,
          inputFormat: 'pkcs8-pem' as const,
          spkiPem: '-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----',
          pkcs8Pem: '-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----',
        },
      },
    });

    const text = getByTestId('openssl-like-view').textContent ?? '';
    expect(text).toContain('Private-Key: (2048 bit)');
    expect(text).toContain('modulus:');
    expect(text).toContain('publicExponent: 65537 (0x10001)');
    expect(text).toContain('Private Key PEM (PKCS#8)');
  });

  it('renders a public EC key with pub block and curve', () => {
    const { getByTestId } = render(OpenSslLikeTextView, {
      props: {
        keyData: {
          kind: 'public' as const,
          algorithm: 'EC',
          keySize: 256,
          namedCurve: 'P-256',
          keyId: 'AA:BB:CC',
          isEncrypted: false,
          inputFormat: 'spki-pem' as const,
          spkiPem: '-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----',
        },
      },
    });

    const text = getByTestId('openssl-like-view').textContent ?? '';
    expect(text).toContain('Public-Key: (256 bit)');
    expect(text).toContain('pub:');
    expect(text).toContain('ASN1 OID: P-256');
    expect(text).toContain('Public Key PEM (SPKI)');
  });
});
