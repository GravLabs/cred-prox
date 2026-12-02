# mTLS vendor stand-in for the Azure deploy. Build context is the sample directory
# and ./generate-certs.sh must have run first (it writes certs/ca.crt and
# certs/standin.p12):
#   docker build -f infra/standins/mtls/Dockerfile -t <registry>/vend-mtls .
# Offline, nginx does the certificate check in front of WireMock and forwards an
# X-Vendor-Client-Cert marker header. Here WireMock terminates TLS itself and
# requires a client certificate chained to the sample CA: the certificate check
# happens at the TLS layer, stronger than the offline header matcher, and no
# such header exists - so this image ships its own mapping set without the
# marker-header lines (infra/standins/mtls/mappings). The kit's ingress uses tcp
# transport so the handshake really reaches this container (citation in
# infra/main.bicep). All passwords are local to this container; no secret ships.
FROM wiremock/wiremock:3.9.2
COPY infra/standins/mtls/mappings/ /home/wiremock/mappings/
COPY certs/ca.crt ./sample-ca.crt
COPY certs/standin.p12 ./standin.p12
# JKS for both stores: WireMock's keystore and truststore types default to JKS.
RUN keytool -importcert -noprompt -alias sample-ca -file sample-ca.crt \
      -keystore trust.jks -storetype JKS -storepass changeit \
    && keytool -importkeystore -noprompt -srckeystore standin.p12 -srcstoretype PKCS12 \
      -srcstorepass changeit -destkeystore keystore.jks -deststoretype JKS \
      -deststorepass changeit \
    && rm sample-ca.crt standin.p12
# Every element is a flag (the entrypoint prepends java only for an empty or
# dash-leading first argument); --disable-http removes the plaintext listener
# and --key-manager-password beats the JVM default, which differs from the
# store password.
CMD ["--disable-http", "--https-port", "8443", "--https-require-client-cert", \
     "--https-truststore", "/home/wiremock/trust.jks", \
     "--truststore-password", "changeit", \
     "--https-keystore", "/home/wiremock/keystore.jks", \
     "--keystore-password", "changeit", \
     "--key-manager-password", "changeit"]
