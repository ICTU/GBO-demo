#!/bin/sh
# Starts walt.id's wallet and the page in one container: the wallet has no
# login, listens on the loopback interface only, and so answers no one else.
set -eu
business-wallet-demo wallet-config --dir=/waltid-wallet-api2/config \
  --reader-roots="$EBW_READER_ROOTS"
# When the wallet stops, the page stops too.
(
  java -cp @/app/jib-classpath-file id.walt.wallet2.MainKt || true
  kill 1
) &
exec business-wallet-demo
