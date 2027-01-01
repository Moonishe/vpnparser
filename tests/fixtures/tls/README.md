# Throwaway TLS fixtures

Certificate material used **only** by `tests/test_pinned_transport_tls.py`,
which needs a real TLS server to prove that a pinned request verifies the
hostname it asked for.

| File | Purpose |
|------|---------|
| `ca.pem` | the test CA — handed to the client as the only trust anchor |
| `alpha.pem` | leaf certificate + key for `alpha.sni.test` |
| `beta.pem` | leaf certificate + key for `beta.sni.test` |

Both leaves are issued by the same CA and served by the same socket, selected
by SNI. A third hostname deliberately has **no** certificate, so the test can
assert that a request for it fails verification instead of riding on the
connection another hostname established.

Everything here is generated, disposable and public by construction: the
private keys are committed precisely so the tests need no key-generation
dependency at run time. `.sni.test` names are reserved by
[RFC 6761](https://www.rfc-editor.org/rfc/rfc6761) and never resolve.

Run this in `tests/fixtures/tls` to renew the certificates using the existing
fixture leaf keys. The CA key is ephemeral. Include key identifiers and CA
key usage for strict X.509 verification on Python 3.13. The tests themselves
do not depend on `cryptography`.

```python
import datetime
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

BEFORE = datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
AFTER = datetime.datetime(2050, 1, 1, tzinfo=datetime.UTC)

ca_key = ec.generate_private_key(ec.SECP256R1())
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "vpnparser test CA")])
ca = (
    x509.CertificateBuilder()
    .subject_name(ca_name)
    .issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(BEFORE)
    .not_valid_after(AFTER)
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .add_extension(
        x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), False
    )
    .add_extension(
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True,
            crl_sign=True,
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    )
    .sign(ca_key, hashes.SHA256())
)
Path("ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
for name in ("alpha", "beta"):
    path = Path(f"{name}.pem")
    pem = path.read_bytes()
    old = x509.load_pem_x509_certificate(pem)
    hostname = f"{name}.sni.test"
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(ca_name)
        .public_key(old.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(BEFORE)
        .not_valid_after(AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), False)
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    start = pem.index(b"-----BEGIN CERTIFICATE-----")
    end = pem.index(b"-----END CERTIFICATE-----") + len(b"-----END CERTIFICATE-----")
    path.write_bytes(
        pem[:start] + cert.public_bytes(serialization.Encoding.PEM).rstrip() + pem[end:]
    )
```
