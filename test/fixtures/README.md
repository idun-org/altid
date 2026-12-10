# Test certificates

These are synthetic RSA certificates and a deliberately public test-only private key. They are not OCES certificates, are not registered with AltID, and must never be used outside these tests. The leaf is signed by the synthetic test root. Both are valid from 2026-01-01 to 2036-01-01, and tests use a fixed clock in December 2026. The root private key is not needed by the tests.

`test-verifier.cer` is the same leaf in DER format. `test-verifier.p12` contains the same private key, leaf and root, protected by the deliberately public fixture password `synthetic-pkcs12-password`. PKCS#12/CLI integration tests require OpenSSL 3+ and run on macOS/Linux. Their token is generated temporarily and removed after the tests.
