#!/usr/bin/env bash
# Starts Domibus as one party: start.sh <directory in /keys> <key alias>.
# It listens on the address of QERDS_LISTEN_HOST only, as its administration
# keeps the default password: the network of this test, not that of the demo.
# Domibus takes its properties from the environment.
set -euo pipefail

keys="/keys/$1"
store="$(cat "${keys}/store")"
# A restart of the container finds the address already there.
listener="<Connector port=\"8080\" address=\"${QERDS_LISTEN_HOST}\""
grep -qF "${listener}" /data/tomcat/conf/server.xml ||
  sed -i "0,/<Connector port=\"8080\"/s//${listener}/" /data/tomcat/conf/server.xml
grep -qF "${listener}" /data/tomcat/conf/server.xml
exec env \
  DB_TYPE=H2 DB_USER=edelivery "DB_PASS_FILE=${keys}/database" \
  "ACTIVEMQ_PASSWORD_FILE=${keys}/queue" \
  CHECK_DEFAULT_PASSWD=false SETUP_HTTP_PROXY=false MEMORY_SETTING_MAX=-Xmx1024m \
  "domibus.security.keystore.location=${keys}/keystore.p12" \
  "domibus.security.keystore.password=${store}" \
  "domibus.security.key.private.alias=$2" \
  "domibus.security.key.private.password=${store}" \
  "domibus.security.truststore.location=${keys}/truststore.p12" \
  "domibus.security.truststore.password=${store}" \
  entrypoint.sh
