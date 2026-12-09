# seal: CVE-2026-45447 (OpenSSL PKCS7_verify() use-after-free when the SignedData
# digestAlgorithms is an empty SET). The wheels link OpenSSL statically, so the fix is
# to build them against a fixed OpenSSL. Every OpenSSL build of this tree sources this
# file right after pyca/infra@d8ac2454's cryptography-linux/openssl-version.sh: it keeps
# pyca's OPENSSL_BUILD_FLAGS* and only moves OpenSSL 3.5.2 -> 3.5.7 (the fixed 3.5.x;
# 45.0.7's openssl-sys 0.9.108 refuses OpenSSL 4.x).
export OPENSSL_VERSION="openssl-3.5.7"
export OPENSSL_SHA256="a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8"
