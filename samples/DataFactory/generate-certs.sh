#!/usr/bin/env bash
# Local test PKI for the Data Factory example:
#   certs/ca.crt|ca.key            the sample CA (created once, reused)
#   certs/server.crt|server.key    the mTLS vendor's nginx certificate (once)
#   secrets.d/CredProx__Secrets__vendorClientCert
#                                  key-per-file secret: the client cert bundle
#                                  (cert + key) CredProx presents on both hops
#   certs/standin.crt|key|p12      the Azure stand-in server certificate (once):
#                                  signed by the sample CA, SANs name both
#                                  stand-in app names plus localhost, bundled as
#                                  a WireMock keystore (the password is local to
#                                  the container image build, no secret ships)
#
# Usage:
#   ./generate-certs.sh                     # client cert CN=factory-client-01
#   ./generate-certs.sh factory-client-02   # rotation: replace the bundle live
set -euo pipefail
cd "$(dirname "$0")"

CLIENT_CN="${1:-factory-client-01}"
mkdir -p certs secrets.d

if [ ! -f certs/ca.crt ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout certs/ca.key -out certs/ca.crt \
    -subj "/CN=CredProx sample CA"
fi

if [ ! -f certs/server.crt ]; then
  openssl req -newkey rsa:2048 -nodes \
    -keyout certs/server.key -out certs/server.csr -subj "/CN=localhost"
  openssl x509 -req -in certs/server.csr -CA certs/ca.crt -CAkey certs/ca.key \
    -CAcreateserial -days 30 -out certs/server.crt \
    -extfile <(printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n')
  rm -f certs/server.csr
fi

if [ ! -f certs/standin.crt ]; then
  # Server identity for both Azure stand-ins. The SANs must match the app names
  # the bicep deploys (their defaults are listed here); custom names mean
  # editing STANDIN_SAN and deleting certs/standin.crt before rerunning.
  STANDIN_SAN='DNS:credprox-m57-vend-session,DNS:credprox-m57-vend-mtls,DNS:localhost'
  openssl req -newkey rsa:2048 -nodes \
    -keyout certs/standin.key -out certs/standin.csr -subj "/CN=credprox-m57-vend-session"
  openssl x509 -req -in certs/standin.csr -CA certs/ca.crt -CAkey certs/ca.key \
    -CAcreateserial -days 30 -out certs/standin.crt \
    -extfile <(printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$STANDIN_SAN")
  rm -f certs/standin.csr
  openssl pkcs12 -export -out certs/standin.p12 \
    -in certs/standin.crt -inkey certs/standin.key -passout pass:changeit -name standin
fi

openssl req -newkey rsa:2048 -nodes \
  -keyout "certs/${CLIENT_CN}.key" -out "certs/${CLIENT_CN}.csr" -subj "/CN=${CLIENT_CN}"
openssl x509 -req -in "certs/${CLIENT_CN}.csr" -CA certs/ca.crt -CAkey certs/ca.key \
  -CAcreateserial -days 30 -out "certs/${CLIENT_CN}.crt" \
  -extfile <(printf 'extendedKeyUsage=clientAuth\n')
rm -f "certs/${CLIENT_CN}.csr"

cat "certs/${CLIENT_CN}.crt" "certs/${CLIENT_CN}.key" \
  > secrets.d/CredProx__Secrets__vendorClientCert

echo "Wrote secrets.d/CredProx__Secrets__vendorClientCert with CN=${CLIENT_CN}."
echo "Trust the CA when running the gateway:  SSL_CERT_FILE=\$PWD/certs/ca.crt dotnet run"
