#!/usr/bin/env bash
# Makes the test keys of the access points in /keys, once: a second run keeps
# what is there. The authority and the company side know each other's
# certificate. The impostor has a key of its own under the authority's name.
# Runs as root in the Domibus image, which has keytool.
set -euo pipefail

cd /keys
[[ -f complete ]] && exit 0
rm -rf authority company impostor ./*.pem

secret() { od -An -N24 -tx1 /dev/urandom | tr -d ' \n'; }

for party in authority company impostor; do
  mkdir "${party}"
  for name in store database queue; do secret >"${party}/${name}"; done
  alias="${party/impostor/authority}"
  keytool -genkeypair -alias "${alias}" -keyalg RSA -keysize 3072 -sigalg SHA256withRSA \
    -validity 3650 -dname "CN=${alias}, O=GBO demo test access point, C=NL" \
    -keystore "${party}/keystore.p12" -storetype PKCS12 -storepass:file "${party}/store"
  keytool -exportcert -rfc -alias "${alias}" -keystore "${party}/keystore.p12" \
    -storepass:file "${party}/store" -file "${party}.pem"
done

trust() { # <party> <alias> <certificate>
  keytool -importcert -noprompt -alias "$2" -file "$3" \
    -keystore "$1/truststore.p12" -storetype PKCS12 -storepass:file "$1/store"
}
trust authority authority authority.pem
trust authority company company.pem
trust company authority authority.pem
trust company company company.pem
trust impostor authority impostor.pem
trust impostor company company.pem

chown -R 1000 .
chmod -R go= .
touch complete
