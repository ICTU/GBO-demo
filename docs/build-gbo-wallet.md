# Build the GBO demo wallet with your own CAs

The GBO demo wallet is a build of the EUDI reference wallet for Android and iOS.
This guide sets up the demo with CAs you create yourself and builds a wallet
that trusts them. You do not need the managed CAs of the GBO simulation, and you
share no key with anyone.

A CA of your own works only with a wallet you build yourself. The published GBO
wallet builds and the NL Wallet keep trusting only the managed CAs.

## How the wallet finds your CAs

The app contains no issuer, reader or registrar CA. It gets three build inputs:

| Input           | Android property         | iOS build setting      | Value                                               |
| --------------- | ------------------------ | ---------------------- | --------------------------------------------------- |
| Trust host      | `gbo.dev.trustBaseUrl`   | `GBO_TRUST_BASE_URL`   | `EUDI_TRUST_PUBLIC_URL` of your demo                |
| Issuer          | `gbo.dev.issuerBaseUrl`  | `GBO_ISSUER_BASE_URL`  | `ISSUER_PUBLIC_URL` of your demo                    |
| Trust list root | `gbo.dev.loteRootBase64` | `GBO_LOTE_ROOT_BASE64` | your `lote-ca-cert.pem`, as base64 of the DER bytes |

The app downloads four signed lists from the trust host and accepts them only
when their signature chains to the trust list root it was built with. The lists
name the CAs. So a change of CA needs new lists, and only a change of the trust
list root or of one of the two URLs needs a new app. See
[the GBO trust lists](gbo-trust-lists.md).

## What you need

- The demo's own [requirements](../README.md#requirements), including Go on the
  host. Its "wallet with a PID" is the app you build here.
- Three HTTPS addresses that the phone and the containers can reach, with
  certificates that a phone accepts: `ISSUER_PUBLIC_URL`,
  `EUDI_TRUST_PUBLIC_URL` and `EUDI_BRI_URL`. See
  [public URLs and ports](../README.md#public-urls-and-ports).
- For Android: macOS or Linux, JDK 21 and an Android SDK with platform API 37
  and its build tools. The app runs on Android 10 and later.
- For iOS: a Mac with Apple silicon and Xcode 27. The app runs on iOS 17 and
  later. For an iPhone you also need an Apple developer team that can register
  an App ID with an App Group; for the simulator you do not.

## 1. Create the CAs

Do this in a new checkout of this repository, before the first
`Gbo__Profiles=full aspire run`. Certificates that the demo issued under other
CAs stay signed by those CAs.

The demo never creates the issuer and reader CA for you. The script below does.
It stops when a file is already there.

```bash
(
  set -eu
  umask 077
  dir=.local/secrets/development-ca
  mkdir -p "$dir"
  create_ca() {
    [ ! -e "$dir/$1-ca-key.pem" ] && [ ! -e "$dir/$1-ca-cert.pem" ] ||
      { echo "$1 CA already exists in $dir" >&2; exit 1; }
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
      -out "$dir/$1-ca-key.pem"
    openssl req -new -x509 -sha256 -days 3650 -key "$dir/$1-ca-key.pem" \
      -out "$dir/$1-ca-cert.pem" -config /dev/stdin <<CNF
[req]
prompt = no
distinguished_name = dn
x509_extensions = ca
[dn]
C = NL
O = Example organisation
CN = $2
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
  }
  create_ca issuer ca.gbo-eaa
  create_ca reader ca.gbo-wrpac
)
```

Replace `Example organisation` with your own name. Keep the two common names:
`aspire/scripts/provision.sh publish-trust-lists` recognizes the role of a CA by
them and refuses others. If you bring existing CAs, they need these names too,
and a P-256 key in an unencrypted PKCS#8 PEM file.

| CA                     | Signs                                                    | Created by                                               |
| ---------------------- | -------------------------------------------------------- | -------------------------------------------------------- |
| Issuer, `ca.gbo-eaa`   | the certificates that sign attestations and status lists | the script above                                         |
| Reader, `ca.gbo-wrpac` | the access certificates of issuers and verifiers         | the script above                                         |
| Registrar              | the registration certificates                            | `aspire/scripts/provision.sh development-registrar-root` |
| Test PID               | the test PID                                             | `aspire/scripts/provision.sh test-pid`                   |
| Trust list root        | the certificate that signs the trust lists               | `aspire/scripts/provision.sh trust-list-signer`          |

## 2. Set up the demo and publish the lists

Set the parameters as in
[the complete demo, with EUDI](../README.md#the-complete-demo-with-eudi). The
addresses go into certificates and into the app, so choose them first. Then
create the other roots and publish the lists:

```bash
aspire/scripts/provision.sh development-registrar-root
aspire/scripts/provision.sh test-pid
aspire/scripts/provision.sh trust-list-signer
aspire/scripts/provision.sh publish-trust-lists
```

The issuer also checks who made the wallet, and whether that wallet was revoked.
This app gets its wallet attestation from the public development wallet provider
of the EUDI reference wallet, `https://dev.wallet-provider.eudiw.dev`. That
provider signs its attestations under one CA and its status lists under another.
Both certificates are in the Android app's source. Trust them in your issuer:

```bash
mkdir -p .local/wallet-roots
source=https://raw.githubusercontent.com/jeroendk/eudi-app-android-wallet-ui/gbo/main/resources-logic/src/main/res/raw
curl -fsSL -o .local/wallet-roots/eudi-wallet-providers.pem "$source/pidissuerca02_eu.pem"
curl -fsSL -o .local/wallet-roots/eudi-wallet-status-roots.pem "$source/pidissuerca02_lu.pem"
for file in eudi-wallet-providers eudi-wallet-status-roots; do
  openssl x509 -in ".local/wallet-roots/$file.pem" -noout -subject -fingerprint -sha256
done
```

Both are named `PID Issuer CA 02` of `EUDI Wallet Reference Implementation`.
Compare the fingerprints:

| File                           | Country | SHA-256 fingerprint                                                                               |
| ------------------------------ | ------- | ------------------------------------------------------------------------------------------------- |
| `eudi-wallet-providers.pem`    | EU      | `3B:0A:22:3E:87:48:F3:C4:22:17:29:8A:D9:05:EC:F1:A1:04:E7:3C:D2:C5:4F:F2:1D:A1:6F:DA:80:70:B2:97` |
| `eudi-wallet-status-roots.pem` | LU      | `7D:87:13:F9:AE:AA:82:12:44:A2:2E:35:59:E0:95:E5:BB:84:CC:E6:D7:32:84:0A:9D:37:10:55:A3:05:91:78` |

Start the demo with `Gbo__Profiles=full aspire run` (in `aspire/`) and register
the demo sources as in [the complete demo, with EUDI](../README.md#start). Then
check from outside, preferably in the browser of the phone, that the lists and
the issuer answer:

```bash
ISSUER_PUBLIC_URL=$(cd aspire && aspire secret get Parameters:issuer-public-url --non-interactive | tail -1)
EUDI_TRUST_PUBLIC_URL=$(cd aspire && aspire secret get Parameters:eudi-trust-public-url --non-interactive | tail -1)
for role in PID PubEAA WRPAC WRPRC; do
  curl -fsS -o /dev/null -w "%{http_code} $role\n" "${EUDI_TRUST_PUBLIC_URL%/}/lote/${role}Providers.jwt"
done
curl -fsS "${ISSUER_PUBLIC_URL%/}/.well-known/openid-credential-issuer/test-pid/eudi" | jq -r .credential_issuer
```

Expect four times `200`, not a redirect, and your `ISSUER_PUBLIC_URL` followed
by `/test-pid/eudi`.

## 3. Set the build inputs

Run this in the checkout of the demo, and build in the same terminal. It takes
the root from your own disk. Do not take it from the trust host instead: the
root is what lets the app check that host.

```bash
ISSUER_PUBLIC_URL=$(cd aspire && aspire secret get Parameters:issuer-public-url --non-interactive | tail -1)
EUDI_TRUST_PUBLIC_URL=$(cd aspire && aspire secret get Parameters:eudi-trust-public-url --non-interactive | tail -1)
root=.local/public-certificates/development-ca/lote-ca-cert.pem
export GBO_TRUST_URL="${EUDI_TRUST_PUBLIC_URL%/}"
export GBO_ISSUER_URL="${ISSUER_PUBLIC_URL%/}"
export GBO_LOTE_ROOT="$(openssl x509 -in "$root" -outform DER | openssl base64 -A)"
openssl x509 -in "$root" -noout -subject -fingerprint -sha256
```

Only this public certificate goes into the app. The files in
`.local/lote-signer/` and `.local/secrets/` never do.

## 4. Build for Android

The app builds from three public parts: the app, the wallet SDK and a release of
the trust list library. Fetch them into a new directory next to the demo:

```bash
mkdir ../gbo-wallet-android && cd ../gbo-wallet-android
git clone --branch gbo/main https://github.com/jeroendk/eudi-app-android-wallet-ui.git app
git clone --branch 0.32.0-gbo.1 https://github.com/jeroendk/eudi-lib-android-wallet-core.git wallet-core
curl -fsSLO https://github.com/jeroendk/eudi-lib-kmp-etsi-1196x2/releases/download/v0.5.0-alpha.1-gbo.3/GboEtsiAndroidMaven.zip
openssl dgst -sha256 GboEtsiAndroidMaven.zip
unzip -q GboEtsiAndroidMaven.zip -d maven
```

The checksum must be
`14bc8581ef95fe7033bf605206c140942b3d17446397d43a53874569c09fa5d8`.

Set `JAVA_HOME` to your JDK 21 and `ANDROID_HOME` to your Android SDK, and build
the `devDebug` variant. Only the `dev` variants contain the GBO trust
configuration.

```bash
export GBO_WALLET_CORE_PATH="$PWD/wallet-core" GBO_LOTE_MAVEN="$PWD/maven"
cd app
./gradlew :app:assembleDevDebug \
  -Pgbo.abi=arm64-v8a \
  -Pgbo.dev.trustBaseUrl="$GBO_TRUST_URL" \
  -Pgbo.dev.issuerBaseUrl="$GBO_ISSUER_URL" \
  -Pgbo.dev.loteRootBase64="$GBO_LOTE_ROOT"
adb install -r app/build/outputs/apk/dev/debug/app-dev-debug.apk
```

Use `-Pgbo.abi=x86_64` for an x86 emulator, or leave it out for all processors
and a larger file. The app has the id `eu.europa.ec.euidi.dev`, the same as a
development build of the EUDI reference wallet itself, so a phone can hold only
one of them. Gradle signs it with the debug key of your computer; keep using
that computer, or that key, to update the app without losing its documents.

## 5. Build for iOS

Xcode fetches the forked SDKs itself, at the versions the project fixes. Start
in the checkout of the demo:

```bash
git clone --branch gbo/main https://github.com/jeroendk/eudi-app-ios-wallet-ui.git ../gbo-wallet-ios
cd ../gbo-wallet-ios
export SWIFTPM_MIRROR_CONFIG="$PWD/EudiReferenceWallet.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/configuration/mirrors.json"
```

The mirror file sends indirect dependencies to the same forks. Without it the
build can take the original SDKs.

### Simulator

```bash
xcodebuild -project EudiReferenceWallet.xcodeproj \
  -scheme 'EUDI Wallet Dev' -configuration 'Debug Dev' \
  -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath build -clonedSourcePackagesDirPath build/SourcePackages \
  -scmProvider system -onlyUsePackageVersionsFromResolvedFile \
  -skipPackagePluginValidation -skipMacroValidation \
  ARCHS=arm64 ONLY_ACTIVE_ARCH=YES \
  CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= PROVISIONING_PROFILE_SPECIFIER= \
  GBO_TRUST_BASE_URL="$GBO_TRUST_URL" \
  GBO_ISSUER_BASE_URL="$GBO_ISSUER_URL" \
  GBO_LOTE_ROOT_BASE64="$GBO_LOTE_ROOT" \
  build
xcrun simctl install booted "build/Build/Products/Debug Dev-iphonesimulator/GBO Demo Wallet.app"
```

The last command needs a running simulator. Keep the ad-hoc signature: without
one the app cannot use the keychain.

### iPhone

The project carries the app id and the team of the GBO builds. Replace both with
your own: open `EudiReferenceWallet.xcodeproj` in Xcode, select the target
`EudiWallet`, and under **Signing & Capabilities** for `Debug Dev` choose your
team and a bundle identifier of your own. The App Group and the keychain group
follow the bundle identifier; do not remove them. The target
`EudiReferenceWalletIDProvider` is not part of the app and can stay as it is.

Connect the iPhone, look up its id with `xcrun devicectl list devices`, and
build:

```bash
export IPHONE_ID='YOUR-DEVICE-ID'
xcodebuild -project EudiReferenceWallet.xcodeproj \
  -scheme 'EUDI Wallet Dev' -configuration 'Debug Dev' \
  -destination "id=$IPHONE_ID" \
  -derivedDataPath build -clonedSourcePackagesDirPath build/SourcePackages \
  -scmProvider system -onlyUsePackageVersionsFromResolvedFile \
  -skipPackagePluginValidation -skipMacroValidation -allowProvisioningUpdates \
  GBO_TRUST_BASE_URL="$GBO_TRUST_URL" \
  GBO_ISSUER_BASE_URL="$GBO_ISSUER_URL" \
  GBO_LOTE_ROOT_BASE64="$GBO_LOTE_ROOT" \
  build
xcrun devicectl device install app --device "$IPHONE_ID" \
  "build/Build/Products/Debug Dev-iphoneos/GBO Demo Wallet.app"
```

## 6. Check the wallet

1. In the app, add a document from the list, choose the test PID and pick the
   test person with BSN `999991772`. The app refuses a PID whose issuer it does
   not trust, so this shows that the trust list root, the PID list and the
   wallet provider are right.
2. Open the developer portal of your demo on a computer, choose an income
   statement and select "EU-wallet" above the QR code. Scan the upper QR code
   from the home screen of the app, under "Authenticate"; the scanner under "Add
   document" only takes offers, such as the test PID. The QR codes on the
   landing page are for the NL Wallet only. Share the BSN from the test PID; the
   app refuses a verifier that is not under a reader CA in the lists.
3. The app opens a page of the issuer in the browser. Press "Kaart ophalen"
   there to return to the app, and accept the income statement. For anything but
   a PID the app only warns when it does not trust the issuer, so check that
   there is no such warning.

An income statement that you add from the list in the app logs in at the
authorization server of the ASI route. That needs the `asi` profile on top of
`full` (`Gbo__Profiles=full,asi`); see [the ASI route](asi-route.md).

| Symptom                                           | Look at                                                                                                               |
| ------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| No issuers, or nothing is trusted                 | the three build inputs, the fingerprint of the root, the four list addresses and whether the lists have expired       |
| The issuer refuses the wallet                     | `eudi-wallet-providers.pem`; after a change restart `credential-issuer-materialize` and then `eudi-credential-issuer` |
| The test PID fails with `temporarily_unavailable` | `eudi-wallet-status-roots.pem`, or the wallet provider's status list cannot be reached                                |
| `requires its own GBO root` while publishing      | the common names of your CAs                                                                                          |
| A new CA is not trusted yet                       | the app keeps a list for an hour                                                                                      |

[The debugging runbook](debugging-eudi-wallet.md) goes further.

## Keep it working

- A list is valid for at most 30 days.
  `aspire/scripts/provision.sh publish-trust-lists` prints the end as
  `next-update`, and with unchanged CAs it renews only within the last day. Run
  it daily, or renew earlier with
  `aspire/scripts/provision.sh publish-trust-lists GBO_LOTE_PUBLISH_FLAGS=--renew`.
  The app does not need a new build.
- Back up `.local/lote-signer/`. Without it you cannot sign lists that your
  installed apps accept, and every app needs a new build.
- Keep all private keys out of version control and out of the app.

## Limits

- **Your lists also contain the CAs of the NL Wallet's pre-production
  environment**, among them the managed GBO CAs.
  `aspire/scripts/provision.sh publish-trust-lists` always adds them, so your
  wallet trusts those as well.
- The app accepts cards only from the issuers built into it: `rvig`,
  `belastingdienst`, `demo-unsecured` and `test-pid`. It refuses an offer or QR
  code of any other source. For a source you onboard yourself, add it to
  `issuerUrls` in `GboTrust.kt` (Android) or `GboTrust.swift` (iOS) and build
  the app again.
- The app accepts only lists of the scheme operator `GBO Demo` in the territory
  `NL`, which is what the demo publishes.
- The wallet provider is run by the EUDI reference implementation, not by you or
  GBO.
- This is a demo wallet for fictitious persons. It does not check whether a CA
  or its certificates were revoked; see
  [the shortcuts](gbo-trust-lists.md#wallet-builds).
