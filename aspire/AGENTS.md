# aspire

## Purpose

The Go Aspire AppHost that runs the whole demo locally (`apphost.go`, helpers in
`model.go`). It replaced the compose files and the Makefile: a new service,
setting or run-once step goes here, not in a compose file. It does not deploy;
the simulation deployment has its own charts in `deploy/`.

## Contracts

- Profiles are `Gbo__Profiles` (default `dvtp`), not launch profiles. A resource
  only exists when its profile is on; code that refers to another resource
  checks `m.resources[name]` first.
- Ports a URL, certificate or wallet registration names are fixed
  (`HttpEndpointPort`, unproxied); the rest are assigned per run. Change a fixed
  port together with everything that names it.
- Every URL in the model is the http one. `https-proxy` serves the frontends
  over https on localhost too and rewrites their origins in responses; a new
  browser-facing frontend goes through `frontend`, which adds it there.
- Secrets are generated on the first run into the AppHost user secrets; never
  put a fixed secret value in `apphost.go`. Former `.env` settings are `Gbo:*`
  settings, read once at start.
- Every resource has one dashboard group tag (`m.classify`) and at most one
  organisation (`setNetworks`, the `network` trait: a label only); the AppHost
  stops when a resource lands in two.
- A listener behind an Inway, a source API and a delivery logbook's write API
  answer only on their own Docker network: `m.isolate`, and `m.aliasOn` for
  every URL that points at them, contract seeds included. Without `isolate` a
  new one answers every container
  ([../docs/fsc-service-isolation.md](../docs/fsc-service-isolation.md)).
- A step that needs files a person provisions first (CAs, wallet registrations,
  `aspire/scripts/provision.sh`) is added only when those files exist, with a
  notice otherwise, so a fresh checkout still starts.

## Patterns

- Porting a compose service from main: add the resource in its profile block,
  give it a network and group, nest run-once steps under the resource they serve
  (`nestUnder`), and map each Makefile target to a run-once resource or a
  `provision.sh` step.
- A Go AppHost preview gap gets a `TODO(go-apphost/<gap>)` in the code and a row
  in `GO-APPHOST.md`.

## Pitfalls

- A seed or URL that names an alias no container has leaves every resource
  healthy; only the request through the Inway fails. After changing one, go
  through the consent flow.
- `aspire stop` returns before the containers are gone; starting again at once
  opens a PostgreSQL volume twice (README.md, Run).
- An error inside a callback (`WithArgsCallback`) has to panic: the SDK reports
  that to Aspire, which then does not start the resource. A logged error starts
  it with the argument missing.
- Bind-mounted certificates and rendered configuration change under a running
  resource without it noticing: restart the materialize step and then the
  resource from the dashboard. Parameters and settings need the AppHost
  restarted.
- Containers reach host-side endpoints only through Aspire's container tunnel,
  which translates the host URL of model endpoints only; a plain
  `host.docker.internal` URL does not work on Docker Engine (Linux).

## Verify

`go build ./... && go vet .` here, then `aspire run` (or `aspire start`) and
check that every resource is healthy or exited 0:
`aspire describe --format json`. After changing a listener, a network or a seed:
`scripts/check-fsc-isolation.sh` and the consent flow from port 9001. CI builds
the AppHost and does not run it.

## Links

- [README.md](README.md): profiles, settings, secrets, fixed ports, scripts;
  open before adding a setting or port.
- [GO-APPHOST.md](GO-APPHOST.md): what the Go preview cannot do yet and the
  workarounds; open before working around an Aspire limitation.
