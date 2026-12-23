/* Elke link op deze pagina wijst naar een andere service. Waar die
   service draait verschilt per omgeving, dus komt de URL van buiten:
   in de nginx-image uit window.__GBO_RUNTIME_CONFIG__ (envsubst op
   runtime-config.js.template), in de dev-server uit VITE_*, en anders
   uit de compose-defaults hieronder. */

/* Een variabele die envsubst niet kon invullen blijft als letterlijke
   ${VAR} in runtime-config.js staan. De Dockerfile declareert ze
   allemaal leeg, maar een template die daar ooit uit de pas mee loopt
   mag geen kapotte href opleveren. */
function clean(value: string | undefined): string {
  const trimmed = value?.trim() ?? ''
  return /^\$\{.*\}$/.test(trimmed) ? '' : trimmed
}

function resolve(runtime: string | undefined, env: string | undefined, fallback: string): string {
  return clean(runtime) || clean(env) || fallback
}

const rc = typeof window === 'undefined' ? undefined : window.__GBO_RUNTIME_CONFIG__

export const links = {
  developerPortal: resolve(
    rc?.developerPortalUrl,
    import.meta.env.VITE_DEVELOPER_PORTAL_URL,
    'http://localhost:9003',
  ),
  toestemmingsportaal: resolve(
    rc?.toestemmingsportaalUrl,
    import.meta.env.VITE_TOESTEMMINGSPORTAAL_URL,
    'http://localhost:9002',
  ),
  dienstverlener: resolve(
    rc?.dienstverlenerUrl,
    import.meta.env.VITE_DIENSTVERLENER_URL,
    'http://localhost:9001',
  ),
  installatieRegister: resolve(
    rc?.installatieRegisterUrl,
    import.meta.env.VITE_INSTALLATIE_REGISTER_URL,
    'http://localhost:9004',
  ),
  qtsp: resolve(rc?.qtspUrl, import.meta.env.VITE_QTSP_URL, 'http://localhost:9427'),
  /* De GraphQL-playground (GraphiQL 5 + explorer + Voyager) hangt onder de
     developer-portal en bedient elke bron via een bron-keuze — vandaar geen
     eigen env-var meer, maar het pad achter de portal-URL. */
  bronPlayground: `${resolve(
    rc?.developerPortalUrl,
    import.meta.env.VITE_DEVELOPER_PORTAL_URL,
    'http://localhost:9003',
  ).replace(/\/+$/, '')}/playground`,
  jaeger: resolve(rc?.jaegerUrl, import.meta.env.VITE_JAEGER_PUBLIC_URL, 'http://localhost:9686'),
  grafana: resolve(rc?.grafanaUrl, import.meta.env.VITE_GRAFANA_PUBLIC_URL, 'http://localhost:9300'),
  fscControllerBron: resolve(
    rc?.fscControllerBronUrl,
    import.meta.env.VITE_FSC_CONTROLLER_BRON_URL,
    'http://localhost:8095',
  ),
  fscControllerDvtp: resolve(
    rc?.fscControllerDvtpUrl,
    import.meta.env.VITE_FSC_CONTROLLER_DVTP_URL,
    'http://localhost:8096',
  ),
  fscControllerEudi: resolve(
    rc?.fscControllerEudiUrl,
    import.meta.env.VITE_FSC_CONTROLLER_EUDI_URL,
    'http://localhost:8094',
  ),
} as const

/* Sinds nl-wallet v0.5.0 leidt de issuance-server de client_id zélf af uit
   public_url: `x509_san_dns:<host van public_url>` (verifier.rs,
   client_id_from_public_url) en eist de wallet dat de client_id in de
   universal link daar letterlijk aan gelijk is. De server kent geen andere
   waarde — extra SAN's in het reader-cert worden nooit als client_id
   gebruikt — dus is hier niets te configureren: dezelfde afleiding uit
   dezelfde bron is de enige waarde die werkt. */
function clientIdFrom(publicUrl: string): string {
  if (!publicUrl) return ''
  try {
    return `x509_san_dns:${new URL(publicUrl).hostname}`
  } catch {
    return ''
  }
}

/* De QR wordt hier zelf samengesteld (zie src/eudi.ts). Daarvoor moet de
   wallet op de telefoon de issuance-server publiek kunnen bereiken —
   zonder publicUrl valt de QR weg en toont de pagina waarom. */
const eudiPublicUrl = resolve(rc?.eudiPublicUrl, import.meta.env.VITE_EUDI_PUBLIC_URL, '')

export const eudi = {
  publicUrl: eudiPublicUrl,
  clientId: clientIdFrom(eudiPublicUrl),
  ulBase: resolve(
    rc?.eudiUlBase,
    import.meta.env.VITE_EUDI_UL_BASE,
    'https://app.preproductie.wallet.edi.bzk.nl/deeplink/disclosure_based_issuance',
  ),
} as const

/* Vaste externe bronnen — die verhuizen niet mee met de omgeving. */
export const docs = {
  gbo: 'https://ictu.github.io/GBO/latest/',
  informatiesite: 'https://gbo.pleio.nl/',
  github: 'https://github.com/ICTU/GBO-demo',
  fsc: 'https://fsc-standaard.nl/',
  simulatie: 'https://simulatie.datastelsel.nl/',
  contactMail: 'mailto:gbo@ictu.nl',
} as const

export const versionString = resolve(rc?.versionString, import.meta.env.VITE_VERSION_STRING, '')

/* Of de DvTP-stroom (HypotheekBV, toestemmingsportaal, Installatie Register)
   in deze omgeving draait. De AppHost zet dvtpAvailable op "false" als het
   gestarte profiel die stroom niet bevat; dan wijst de startknop niet naar
   een poort waar niets luistert. Zonder waarde: beschikbaar. */
export const dvtpAvailable = resolve(rc?.dvtpAvailable, import.meta.env.VITE_DVTP_AVAILABLE, 'true') !== 'false'

/* De FSC-controller van de EUDI-afnemer (de EDI-issuer) draait lokaal alleen
   met een EUDI-profiel. De AppHost zet eudiFscAvailable dan op "false", zodat
   de pagina geen link naar een dode poort toont. */
export const eudiFscAvailable =
  resolve(rc?.eudiFscAvailable, import.meta.env.VITE_EUDI_FSC_AVAILABLE, 'true') !== 'false'
