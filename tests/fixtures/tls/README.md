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

Regenerate with a throwaway script (nothing in the repository depends on
`cryptography`):

```python
import datetime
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
    .sign(ca_key, hashes.SHA256())
)
```
