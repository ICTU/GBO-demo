# DvTP onboarding register

Demo service for admitting private parties to one or more sources in the DvTP
chain. Adding a participant means the legal onboarding checks are considered
complete for this demo.

The register stores only:

- the participant's 20-character alphanumeric FSC Peer ID;
- its display name;
- whether the admission is active;
- the FSC Peer IDs of the source holders to which it is admitted.

Source holders, technical system participants and optional demo seeds are
deployment configuration, loaded from `ONBOARDING_CONFIG_PATH` (default:
`/config/onboarding.json`). The image contains `config/demo.json` for the local
demo; a deployment should mount its own file. Technical participants are
included in the internal OpenFTV feed but are neither persisted nor editable
through the UI.

In the deployment configuration, each entry in `integrations` pairs an
integrator's Peer ID with the Peer ID of the service provider it may act for. As
a demo shortcut, the mandate currently covers all of that provider's services
and has no validity period. [#702](https://github.com/ICTU/GBO-demo/issues/702)
will limit each mandate to one or more of those services and specify when it is
valid.

The OpenFTV feed carries the mandates as `acts_for` on the integrator's entry, a
list of `{"peer_id": "…"}`. Contract autosign admits a delegated connection only
for a registered pair, and the request policy checks the mandate on every
delegated call; see [docs/integrator.md](../../docs/integrator.md). An
integration admits no one by itself: the integrator and the service provider
each still need an active participant entry. Every entry carries `acts_for`,
empty when it acts for nobody. If an integration still lists `rules`, the
register rejects the unknown field at startup.

Service providers are deployment configuration too (`service_providers`), keyed
by Peer ID and separate from the seeds, so a party added through the UI can be
registered as well. Each entry lists the services the provider asks consent for,
each with the purpose the citizen is shown and the data sets (`scopes`) that
service may ask consent for, and the return locations the consent portal may
send the citizen back to. A consent flow can only be started for the data sets
of the requested service; the consent portal refuses any other with
`SCOPE_NOT_REGISTERED`. `${VAR}` in a return location is replaced by that
environment variable, without a trailing slash, so a deployment sets its own
host names; startup fails when the variable is unset or empty, when a return
location is empty, when a provider lacks a Peer ID, a service or a purpose, or
when a service has no data sets, an empty one or the same one twice. Like an
integration, a registration admits no one by itself.

```json
{
  "peer_id": "99999999900000000300",
  "return_locations": ["${DIENSTVERLENER_PUBLIC_URL}/return"],
  "services": [
    {
      "service": "aangiftegegevens",
      "purpose": "Hypotheek-aanvraag",
      "scopes": ["bd:ib:2025", "bd:ib:2024"]
    }
  ]
}
```

The consent portal reads `GET /internal/consent-portal/participants/{peer_id}`:
the participant's name, whether it is active, its services, each with its
purpose and data sets, and its return locations. Services and return locations
are empty for a participant without a registration. An unknown Peer ID
returns 404. Demo shortcut: the register keeps these registrations in
configuration rather than in its database, and does not check the shape of a
return location; a real deployment would manage them through the onboarding
process.

Demo shortcuts for the data sets: they are listed per year (`bd:ib:2025`,
`bd:ib:2024`), and the register does not check that a registered data set
exists, because the list of known data sets is the consent portal's
(`CONSENT_KNOWN_SCOPES`). A misspelled data set is registered and can then never
be asked for. The service catalogue
([#382](https://github.com/ICTU/GBO-demo/issues/382)) will derive the data sets
from the legal ceiling per use case and take this registration over.

Kubernetes examples are provided in
[`deploy/helm/gbo-app/examples/dvtp-onboarding-configmap.yaml`](../../deploy/helm/gbo-app/examples/dvtp-onboarding-configmap.yaml)
and
[`deploy/helm/gbo-app/examples/dvtp-onboarding-register-values.yaml`](../../deploy/helm/gbo-app/examples/dvtp-onboarding-register-values.yaml).
The ConfigMap is deployment-owned because Peer IDs identify the actual FSC
organizations in that environment; it must be deployed with the register.

The server-rendered UI is the register's endpoint in the Aspire dashboard: a
port on the host's loopback address, another one each run. Mutating forms
require a per-process CSRF token and a same-origin browser request. The PDP's
policy reads `/internal/openftv/participants` over a dedicated Docker network on
every decision that needs the register (`policies/gbo/register.rego`); the
endpoint is not published as a public internet endpoint by this deployment. The
register shares a dedicated network with the PDP and the consent portal backend,
and no other backend service joins it: `API_LISTEN_HOST` binds the listener to
that network, so it does not answer on the network every container is on
([docs/fsc-service-isolation.md](../../docs/fsc-service-isolation.md#apis-without-a-login)).
The consent portal backend reads
`/internal/consent-portal/participants/{peer_id}` over that network to check a
request to start a consent flow. Demo shortcut: on that network the backend
could also reach the admin forms (the Origin check and CSRF token can be
satisfied server-side); a real deployment would give it a read-only listener or
mutual TLS.

This is intentionally a mock, without user accounts or an onboarding workflow:
anyone with local access to the UI is an administrator. A production deployment
should put the administration UI behind its normal operator authentication and
keep the pull endpoint on a private network or protect it with mTLS, which the
policy's `http.send` call supports without a change to the response shape.

Participants are deactivated rather than deleted, so the register keeps a record
of each revocation. The policy reads the register on every decision, so a
deactivation counts from the next one.

## Structure

The admission rules and use cases live in `internal/onboarding`, together with
the repository port they consume. `internal/httpapi` is the driving adapter and
`internal/sqlite` is the persistence adapter. `main.go` only loads
configuration, wires those parts and manages the process lifecycle.
