# FSC services: reachable only through their Inway

An FSC Inway authenticates the calling peer, checks the connection contract and,
where it has an AuthZEN hook, asks the PDP. Then it forwards the request with
the validated access token in `Fsc-Authorization`. A service behind it does not
verify that token again. It trusts what the Inway did. That is sound only if
nothing but the Inway can reach the service (#700).

Read this before you publish a new FSC service, add an API without a login, or
change the networks a service or an Inway joins.

## The rule

Each listener that is an FSC service endpoint:

1. sits on the network of the Inway that publishes it, `<org>-inway-services`,
   which the Inway shares with nothing of another party, and
2. binds to its own address on that network and nowhere else.

Rule 2 is needed because the same container is on other networks too: Aspire
puts every container on one network of its own, and a source is also on its
organisation's source network. A listener on every interface would be reachable
there, and a separate network would not help.

Aspire has no networks per resource when it runs the demo
([microsoft/aspire#850](https://github.com/microsoft/aspire/issues/850)). The
AppHost therefore creates Docker networks itself (`docker-networks`,
`aspire/scripts/networks.sh`) and joins containers to them with container
runtime arguments. `m.isolate` (`aspire/model.go`) does the first two steps for
a service:

- The service joins `<org>-inway-services` with the alias
  `<service>.<org>-inway`, for example `consent-register.cr-inway`.
- `FSC_LISTEN_HOST` names that alias. The service binds the FSC listener to the
  address the alias resolves to inside the container. If it is empty, the
  listener binds to every interface. Tests use that, and so does the compose
  file `aspire publish` writes, which has one network.
- The service endpoint URL in the contract seeds uses the same alias
  (`m.aliasOn`), so the Inway connects to that address. Keep the two together: a
  seed that names an alias no container has leaves every resource healthy, and
  only the request through the Inway fails.
- Docker forwards a published port to one of the container's networks, the one
  with the highest `gw-priority` (Docker Engine 28 or newer). That has to be the
  network the published listener binds to, because Aspire's health checks come
  in there. `m.join` gives it to the first network.

When a name does not resolve, the service does not start. It does not fall back
to every interface.

```mermaid
flowchart LR
  subgraph aspire["Aspire's network, every container"]
    outway[Outway of a consumer]
    backend[service provider backends]
  end
  outway -->|mTLS| inway[cr-inway]
  inway -->|cr-inway-services| fsc[":4012 status listener<br/>bound to consent-register.cr-inway"]
  backend -. "refused: nothing listens there" .-> fsc
  subgraph consent-register
    fsc
    own[":4002 own API, every interface"]
  end
  backend --> own
```

## Networks

Their Docker names are `gbo-demo-aspire_<name>`. They stay when the AppHost
stops and are reused by the next run. Every container below is on Aspire's
network as well.

| Network              | Who is on it                                                                                                          |
| -------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `bd-inway-services`  | `bd-inway`, the three sidecars, `logboek-levering-bd`, `logboek-levering-lvg`, `graphql-server`, `brp-graphql-server` |
| `brp-inway-services` | `brp-inway`, `brp-sidecar`, `logboek-levering-brp`                                                                    |
| `cr-inway-services`  | `cr-inway`, `consent-register`, `consent-portal-backend`, `data-usage-index`                                          |

`bd-inway` also publishes the RvIG source (`brp`, `gbo-metadata-rvig`) on the
Belastingdienst's peer. That is the onboarding proof's choice
(`fsc-seed-rvig-source`), and this change keeps it. So `brp-sidecar` is on both
source Inway networks, with one listener for each.

### Source networks: one per organisation

There is one network per source organisation, between its sidecar, its source
API and its delivery logbook. No service provider is on them, and no
organisation is on another's.

| Network      | The organisation's own containers                           |
| ------------ | ----------------------------------------------------------- |
| `bd-source`  | `bron-sidecar`, `graphql-server`, `logboek-levering-bd`     |
| `brp-source` | `brp-sidecar`, `brp-graphql-server`, `logboek-levering-brp` |
| `lvg-source` | `lvg-sidecar`, `lvg-graphql-server`, `logboek-levering-lvg` |

Because `bd-inway` publishes services of all three organisations,
`bd-inway-services` holds containers of each. Their listeners other than the FSC
endpoint must therefore not answer there either, nor on Aspire's network. The
graphql-servers' API and the delivery logbooks' write API bind to the
container's alias on its own source network, `<service>.<org>-source`
(`API_LISTEN_HOST`), and callers use that alias.

### APIs without a login

These do not check who calls them, so what they may do is open to every
container that reaches them. Each answers only on a network it shares with its
callers.

| Network           | The API                                                                                                             | Its callers                                                                |
| ----------------- | ------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `dvtp-onboarding` | `dvtp-onboarding-register` :4015, admin forms included: what they change decides which peers the PDP admits         | `openftv-pdp`, `consent-portal-backend`, `consent-authorization-admission` |
| `eudi-internal`   | `eudi-credential-issuer` :8081 (offers, revocations, settings), `test-relying-party` :8081, `test-pid-source` :8080 | `dev-portal-backend`, `qtsp-reference`; the issuer calls `test-pid-source` |

The register binds to `API_LISTEN_HOST`. The other three take a full address
(`ISSUER_INTERNAL_ADDR`, `RP_INTERNAL_ADDR`, `ADDR`), which `m.listenAddr`
gives. Their aliases are `<service>.dvtp-onboarding` and
`<service>.eudi-internal`.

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
  answers only on its organisation's source network, not on Aspire's network
  where the service providers are (REQ-81, GBO-TO R25). The developer portal's
  playground reaches it through the port Aspire publishes on the Docker host's
  loopback address, and `dev-portal-backend` joins all three source networks to
  read the delivery logbooks. Those direct routes skip the PDP: a GBO debugging
  tool that is not deployed. A real source does not expose its API to a GBO
  tool.
- **The Docker host is a way around the isolation on Docker Desktop and
  OrbStack.** Aspire publishes every endpoint on `127.0.0.1`, and there a
  container reaches the host's loopback address as `host.docker.internal`, so it
  can reach an isolated listener through its published port (tested on
  OrbStack). Docker Engine on Linux does not give containers that route: on
  Ubuntu 24.04 with Docker Engine 29.1 no container network reached an isolated
  listener through the host's addresses, the network gateways or
  `host.docker.internal`. The ports are random per run. A real deployment
  publishes no port of these listeners.
- Everything else is on Aspire's one network: the Outways, the Managers and
  Controllers, the source logbooks (`logboek-*`, behind their tokens), the
  decryption component and the service providers. A container there can call any
  organisation's Outway, and so make requests as that organisation. A real
  deployment gives each organisation a network of its own, and every source its
  own decryption component.
- Under compose some of these were on a network of their own, away from the
  service providers: the decryption component, `bd-outway` and `brp-outway` for
  the containers outside the FSC network, and the EUDI database, trust host and
  public issuer port. Now every container reaches them. The database has a
  password, and the trust host and the issuer's public port are public by
  design. The decryption component has no login; it needs the source's key with
  each request, and `bsnk-mock` offers the same operation to every container, as
  it did under compose.
- On the networks of the APIs without a login, every member reaches the whole
  API: `consent-portal-backend` could use the register's admin forms, and
  `qtsp-reference` the issuer's revocations. A real deployment gives a reader a
  listener of its own, or uses mutual TLS.
- `bd-inway` publishes services of three organisations, so their FSC listeners
  (the sidecars, the delivery logbooks' read API, the metadata listeners) share
  `bd-inway-services` and reach each other there. An Inway per organisation
  removes that: RvIG has `brp-inway` already, LVG has none.
- The other listeners of a service, such as the register's :4002, still bind to
  every interface. The Inway can therefore reach them on its network. An Inway
  forwards only to the endpoint of a service its own Controller registered, so
  this is not a path for a consumer.
- Isolation is by network and bind address, which is option (a) of #700. A real
  deployment can add mTLS between the Inway and the service (c), or have the
  service verify the token's signature (b).

## Verify

With the AppHost running and every resource healthy, run
`scripts/check-fsc-isolation.sh`. It takes about half a minute. It probes every
listener in the table, the source APIs and the APIs without a login, from each
network its container is on. Then it checks from every network of the service
provider backends that none of them answers, that the source APIs publish their
port on loopback only, and that no source organisation reaches another's API or
delivery logbook from any network its containers are on. It skips a service that
does not run and names it. A Docker error, a probe container that does not run,
or a run without any probe fails the check with exit status 2.

CI does not run it, since it needs the whole demo. The check says nothing about
whether the Inway still reaches each service: for that, go through the consent
flow once (Hypotheek-BV on port 9001, up to the income data).
