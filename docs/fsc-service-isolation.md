# FSC services: reachable only through their Inway

An FSC Inway authenticates the calling peer, checks the connection contract and,
where it has an AuthZEN hook, asks the PDP. Then it forwards the request with
the validated access token in `Fsc-Authorization`. A service behind it does not
verify that token again. It trusts what the Inway did. That is sound only if
nothing but the Inway can reach the service (#700).

Read this before you publish a new FSC service, move a service to another
compose network, or change the `networks` of an Inway or Outway.

## The rule

Each listener that is an FSC service endpoint:

1. sits on the network of the Inway that publishes it, `<org>-inway-services`,
   which the Inway shares with nothing of another party, and
2. binds to its own address on that network and nowhere else.

Rule 2 is needed because the same container is usually on other networks too,
such as `backend`, its organisation's source network or `fsc-infra`. A listener
on every interface would be reachable there, and a separate network would not
help.

The compose files do this as follows:

- The service joins `<org>-inway-services` with the alias
  `<service>.<org>-inway`, for example `consent-register.cr-inway`.
- `FSC_LISTEN_HOST` names that alias. The service binds the FSC listener to the
  address the alias resolves to inside the container. If it is empty, the
  listener binds to every interface. Tests and the Go AppHost use that.
- The service endpoint URL in the seed scripts and the `Makefile` uses the same
  alias, so the Inway connects to that address.
- A health check on an FSC listener uses the alias too, because `localhost` is
  not bound.

When a name does not resolve, the service does not start. It does not fall back
to every interface.

```mermaid
flowchart LR
  subgraph fsc-infra_default
    outway[Outway of a consumer]
  end
  outway -->|mTLS| inway[cr-inway]
  inway -->|cr-inway-services| fsc[":4012 status listener<br/>bound to consent-register.cr-inway"]
  backend[service providers on backend] -. "refused: nothing listens there" .-> fsc
  subgraph consent-register
    fsc
    own[":4002 own API, every interface"]
  end
  backend --> own
```

## Networks

The fsc-infra project owns these networks, named `<FSC_PROJECT_NAME>_<key>`. The
main stack joins them as external networks. `make fsc-networks` creates them
when the main stack starts without fsc-infra.

| Network              | Who is on it                                                                                        |
| -------------------- | --------------------------------------------------------------------------------------------------- |
| `bd-inway-services`  | `bd-inway`, the three sidecars, `logboek-levering-bd`, `logboek-levering-lvg`, both graphql-servers |
| `brp-inway-services` | `brp-inway`, `brp-sidecar`, `logboek-levering-brp`                                                  |
| `cr-inway-services`  | `cr-inway`, `consent-register`, `consent-portal-backend`, `data-usage-index`                        |
| `bd-outway-clients`  | `bd-outway`, `bron-sidecar`, `lvg-sidecar`                                                          |
| `brp-outway-clients` | `brp-outway`, `brp-sidecar`                                                                         |

The Outway networks keep the sidecars' outgoing calls apart from the Inway
network. The Outway therefore cannot reach the sidecar's listener.

`bd-inway` also publishes the RvIG source (`brp`, `gbo-metadata-rvig`) on the
Belastingdienst's peer. That is the onboarding proof's choice
(`fsc-seed-rvig-source`), and this change keeps it. So `brp-sidecar` is on both
source Inway networks, with one listener for each.

### Source networks: one per organisation

The main stack has one network per source organisation, between its sidecar, its
source API and the logbooks they write to. No service provider is on them, and
no organisation is on another's.

| Network      | The organisation's own containers                                          |
| ------------ | -------------------------------------------------------------------------- |
| `bd-source`  | `bron-sidecar`, `graphql-server`, `logboek-bd`, `logboek-levering-bd`      |
| `brp-source` | `brp-sidecar`, `brp-graphql-server`, `logboek-brp`, `logboek-levering-brp` |
| `lvg-source` | `lvg-sidecar`, `lvg-graphql-server`, `logboek-lvg`, `logboek-levering-lvg` |

Because `bd-inway` publishes services of all three organisations,
`bd-inway-services` holds containers of each. Their listeners other than the FSC
endpoint must therefore not answer there either. The graphql-servers' API and
the delivery logbooks' write API bind to the container's alias on its own source
network, `<service>.<org>-source` (`API_LISTEN_HOST`), and callers use that
alias. `lvg-graphql-server` is on `lvg-source` only and needs no bind host.

## Which listener trusts what

| FSC service                    | Listener                                           | Trusts from the Inway                                           | Bound to                                |
| ------------------------------ | -------------------------------------------------- | --------------------------------------------------------------- | --------------------------------------- |
| `consent-status`               | `consent-register` :4012                           | calling peer (`sub` of `Fsc-Authorization`)                     | `consent-register.cr-inway`             |
| `consent-authorization`        | `consent-portal-backend` :4013                     | calling peer: the provider a pushed request is for              | `consent-portal-backend.cr-inway`       |
| `data-usage-index`             | `data-usage-index` :4019                           | calling peer: the source that registers                         | `data-usage-index.cr-inway`             |
| `data-usage-lookup`            | `data-usage-index` :4020                           | calling peer, checked against `LOOKUP_PEERS`                    | `data-usage-index.cr-inway`             |
| `bri`, `lvg`, `brp`            | `bron-`, `lvg-`, `brp-sidecar` :4011               | the PDP's allow: it swaps the placeholder for the BSN           | `<sidecar>.bd-inway` (and `.brp-inway`) |
| `ldv-lezen-bd`, `-lvg`, `-brp` | `logboek-levering-*` :4018                         | the PDP's allow (`LDV_READ_FSC`): no token of its own           | `<logbook>.<org>-inway`                 |
| `gbo-metadata-bd`, `-rvig`     | `graphql-server` :4100, `brp-graphql-server` :4101 | the PDP's allow (metadata rule); serves only `/.well-known/gbo` | `<server>.bd-inway`                     |

The register's listeners have no AuthZEN hook on `cr-inway`: the connection
contract is the authorization, and the listener reads the peer from the token.
The source listeners take no access decision from the token: they trust that the
PDP behind the Inway allowed the request. They read the token's peer only to
name the caller in their logbook records (`ldv.Client.ForeignProcessor`).

## Demo shortcuts

- The graphql-servers' own API (:4000, :4001, :4008) is not an FSC endpoint and
  answers only on its organisation's source network, not on `backend` where the
  service providers are (REQ-81, GBO-TO R25), and publishes no host port. A
  published port would reach the container from every network through the Docker
  host. The developer portal's playground and `dev-portal-backend` join all
  three source networks to reach the APIs and the logbooks. Those direct routes
  skip the PDP: a GBO debugging tool that is not deployed. A real source does
  not expose its API to a GBO tool.
- The decryption component and the OTel collector are shared and on all three
  source networks. Every source would run its own decryption component.
- `bd-inway` publishes services of three organisations, so their FSC listeners
  (the sidecars, the delivery logbooks' read API, the metadata listeners) share
  `bd-inway-services` and reach each other there. An Inway per organisation
  removes that: RvIG has `brp-inway` already, LVG has none.
- `backend` is still one network for all service providers and GBO's own
  services. A network per organisation is a follow-up.
- The other listeners of a service, such as the register's :4002, still bind to
  every interface. The Inway can therefore reach them on its network. An Inway
  forwards only to the endpoint of a service its own Controller registered, so
  this is not a path for a consumer.
- Isolation is by network and bind address, which is option (a) of #700. A real
  deployment can add mTLS between the Inway and the service (c), or have the
  service verify the token's signature (b).
- The Go AppHost runs every resource on one container network. There
  `FSC_LISTEN_HOST` is unset, so the listeners bind to every interface and the
  isolation does not hold.

## Verify

```bash
# From a service provider backend: the register's FSC listener is not there.
docker compose exec dienstverlener-backend wget -qO- -T 3 http://consent-register:4012/health   # fails
# Through the Inway network it is.
docker compose exec consent-register wget -qO- http://consent-register.cr-inway:4012/health
```

`scripts/check-fsc-isolation.sh` (`make check-fsc-isolation`) probes every
listener in the table, and the source APIs, from each network its container is
on. Then it checks from every network of the service provider backends that none
of them answers, that no source API publishes a host port, and that no source
organisation reaches another's API or delivery logbook from any network its
containers are on. A Docker error, a probe container that does not run, or a run
without any probe fails the check with exit status 2.
