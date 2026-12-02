# Session-login vendor stand-in for the Azure deploy. Build context is the sample
# directory, and ./generate-certs.sh must have run first (it writes
# certs/standin.p12, the WireMock keystore: a sample-CA server certificate whose
# SANs name both stand-in app names plus localhost):
#   docker build -f infra/standins/session/Dockerfile -t <registry>/vend-session .
# The same WireMock mapping set the offline compose stack serves, now over https
# with a real identity: the gateway trusts the sample CA in its system store, so
# it verifies this stand-in by app name instead of accepting WireMock's built-in
# self-signed certificate. The keystore password is local to this container; no
# secret ships (the certificate and CA are public sample material).
FROM wiremock/wiremock:3.9.2
COPY wiremock/session/mappings/ /home/wiremock/mappings/
# WireMock's default keystore type is JKS; convert the sample-CA PKCS#12 bundle.
COPY certs/standin.p12 ./standin.p12
RUN keytool -importkeystore -noprompt -srckeystore standin.p12 -srcstoretype PKCS12 \
      -srcstorepass changeit -destkeystore keystore.jks -deststoretype JKS \
      -deststorepass changeit \
    && rm standin.p12
# The image entrypoint prepends java only when the first argument is empty or
# starts with a dash, so every CMD element must be a flag. --disable-http is
# the no-listener switch (a leading 0 would be dynamic PORT selection, not
# "no port", and a bare 0 never reaches java at all). --key-manager-password
# is given explicitly because the JVM default differs from the store password.
CMD ["--disable-http", "--https-port", "8443", \
     "--https-keystore", "/home/wiremock/keystore.jks", \
     "--keystore-password", "changeit", \
     "--key-manager-password", "changeit"]
