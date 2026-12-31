package main

// Helpers around the generated SDK: configuration lookups, resources the
// AppHost keeps track of by name (the C# AppHost walks builder.Resources
// instead), and the host lookups for Node.js.

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"apphost/modules/aspire"
)

type tracked struct {
	handle aspire.Resource
	nest   func(parent aspire.Resource)
	label  func(tags []string, order int)
	hide   func() // WithHiddenOnCompletion; nil for resources that never complete
	trait  func(name, value string)
	kind   kind
	extra  []kind
}

// kind sorts a resource into one of the dashboard groups (see labelAll).
type kind int

const (
	ownBuild kind = iota
	offTheShelf
	monitoring
	setup
)

// namedContainer is a container the AppHost starts, with a way to add
// container runtime arguments (compose labels) whatever its handle type.
type namedContainer struct {
	name        string
	runtimeArgs func(args []string)
}

type model struct {
	b        aspire.DistributedApplicationBuilder
	repoRoot string
	runMode  bool

	// TODO(go-apphost/typed-model, microsoft/aspire#22572): the Go SDK has no typed enumeration of the
	// model (builder.Resources in C#); DistributedApplicationModel only
	// returns untyped handles. The AppHost keeps its own index instead.
	resources map[string]tracked
	// keepVisible lists setup steps people rerun by hand from the dashboard.
	keepVisible map[string]bool
	// restarts lists the containers Docker starts again after a crash
	// (restartAlways).
	restarts   map[string]bool
	containers []namedContainer
	seeds      []string

	directoryManager aspire.ContainerResource
	// dockerNetworks creates the networks of isolate and join; nil when
	// publishing.
	dockerNetworks aspire.ExecutableResource
}

func newModel(b aspire.DistributedApplicationBuilder) *model {
	dir, err := b.AppHostDirectory()
	if err != nil {
		log.Fatal(aspire.FormatError(err))
	}
	runMode, err := b.ExecutionContext().IsRunMode()
	if err != nil {
		log.Fatal(aspire.FormatError(err))
	}
	return &model{
		b:           b,
		repoRoot:    filepath.Clean(filepath.Join(dir, "..")),
		runMode:     runMode,
		resources:   map[string]tracked{},
		keepVisible: map[string]bool{},
		restarts:    map[string]bool{},
	}
}

// repo returns a path in the repository.
func (m *model) repo(relative string) string { return filepath.Join(m.repoRoot, relative) }

// config reads an AppHost configuration value ("" when unset): launch
// profile environment (Gbo__Profiles), user secrets, or `-- --Key=value`.
func (m *model) config(key string) string {
	v, err := m.b.GetConfiguration().GetConfigValue(key)
	if err != nil {
		log.Fatal(aspire.FormatError(err))
	}
	if v == nil {
		return ""
	}
	return *v
}

func (m *model) configOr(key, fallback string) string {
	if v := m.config(key); v != "" {
		return v
	}
	return fallback
}

// configUnsetOr is configOr for a setting whose empty value means off: only
// an unset key gets the fallback, as ${VAR-default} did in compose.
func (m *model) configUnsetOr(key, fallback string) string {
	v, err := m.b.GetConfiguration().GetConfigValue(key)
	if err != nil {
		log.Fatal(aspire.FormatError(err))
	}
	if v == nil {
		return fallback
	}
	return *v
}

// generated is a password made on first run and kept in the user secrets.
func (m *model) generated(name string) aspire.ParameterResource {
	return m.b.AddParameterWithGeneratedValue(name,
		&aspire.GenerateParameterDefault{MinLength: 24, Lower: true, Upper: true, Numeric: true, Special: false},
		aspire.AddParameterWithGeneratedValueSecret(true),
		aspire.AddParameterWithGeneratedValuePersist(true))
}

// generatedKey is a token or key made on first run and kept in the user
// secrets, like generated. 32 characters: consent-portal-backend refuses a
// shorter SUBJECT_REF_KEY.
func (m *model) generatedKey(name string) aspire.ParameterResource {
	return m.b.AddParameterWithGeneratedValue(name,
		&aspire.GenerateParameterDefault{MinLength: 32, Lower: true, Upper: true, Numeric: true, Special: false},
		aspire.AddParameterWithGeneratedValueSecret(true),
		aspire.AddParameterWithGeneratedValuePersist(true))
}

func (m *model) register(name string, r aspire.Resource, k kind, nest func(aspire.Resource), label func([]string, int)) {
	m.resources[name] = tracked{handle: r, nest: nest, label: label, kind: k}
}

// classify overrides the group a resource got from how it was added.
func (m *model) classify(name string, k kind) {
	if t, ok := m.resources[name]; ok {
		t.kind = k
		m.resources[name] = t
	}
}

func (m *model) trackContainer(name string, c aspire.ContainerResource, k kind) aspire.ContainerResource {
	m.register(name, c, k,
		func(p aspire.Resource) { c.WithParentRelationship(p) },
		func(tags []string, order int) { c.WithTags(tags).WithDisplayOrder(order) })
	m.setHide(name, func() { c.WithHiddenOnCompletion() })
	m.setTrait(name, func(n, v string) { c.WithTrait(n, v) })
	m.containers = append(m.containers, namedContainer{name, func(a []string) { c.WithContainerRuntimeArgs(a) }})
	return c
}

func (m *model) setTrait(name string, trait func(name, value string)) {
	t := m.resources[name]
	t.trait = trait
	m.resources[name] = t
}

// The Docker networks next to Aspire's own (docs/fsc-service-isolation.md):
// one per Inway between it and the services it publishes, one per source
// organisation between its sidecar, its source API and its delivery logbook,
// and one per API without a login of its own, between it and its callers.
//
// TODO(go-apphost/run-networks, microsoft/aspire#850): Aspire puts every
// container on one network of its own and has no networks per resource under
// `aspire run`, so a container joins these through container runtime
// arguments. What keeps the others out is the bind address: a listener that must be isolated binds to the container's
// alias on one of these networks, so on Aspire's network nothing answers.
const (
	bdInway   = "bd-inway-services"
	brpInway  = "brp-inway-services"
	crInway   = "cr-inway-services"
	bdSource  = "bd-source"
	brpSource = "brp-source"
	lvgSource = "lvg-source"
	// The DvTP onboarding register, admin forms included, and the services
	// that read it.
	dvtpOnboarding = "dvtp-onboarding"
	// The internal APIs of the credential issuer and the test relying party,
	// the test PID source, and what calls them.
	eudiInternal = "eudi-internal"

	dockerNetworkPrefix = "gbo-demo-aspire_"
)

// createDockerNetworks adds the run-once step that creates them.
func (m *model) createDockerNetworks() {
	if !m.runMode {
		return
	}
	args := []string{"aspire/scripts/networks.sh"}
	for _, n := range []string{bdInway, brpInway, crInway, bdSource, brpSource, lvgSource, dvtpOnboarding, eudiInternal} {
		args = append(args, dockerNetworkPrefix+n)
	}
	m.dockerNetworks = m.executable("docker-networks", "bash", m.repoRoot, args...)
}

// aliasOn is a container's name on one of these networks, such as
// graphql-server.bd-source. A published compose file has one network, where a
// container only has its own name.
func (m *model) aliasOn(network, name string) string {
	if !m.runMode {
		return name
	}
	return name + "." + strings.TrimSuffix(network, "-services")
}

// listenAddr is the address for a listener that answers on this network only.
// When publishing it is every interface, as for isolate.
func (m *model) listenAddr(network, name string, port int) string {
	if !m.runMode {
		return fmt.Sprintf(":%d", port)
	}
	return fmt.Sprintf("%s:%d", m.aliasOn(network, name), port)
}

// restartAlways makes Docker start these containers again when they exit by
// themselves, as `restart: unless-stopped` did in compose; stopping one from
// the dashboard keeps it stopped. For long-running containers only: a run-once
// step would run again and again.
func (m *model) restartAlways(names ...string) {
	for _, name := range names {
		m.restarts[name] = true
	}
}

// join puts a container on these networks. Docker forwards a published port to
// the container's address on a single network, so the first one has to be the
// network the published listener binds to: Aspire's health checks and the
// frontends on the host come in there.
func (m *model) join(name string, c aspire.ContainerResource, networks ...string) aspire.ContainerResource {
	if !m.runMode {
		return c
	}
	var args []string
	for i, n := range networks {
		spec := fmt.Sprintf("name=%s%s,alias=%s", dockerNetworkPrefix, n, m.aliasOn(n, name))
		if i == 0 {
			spec += ",gw-priority=1"
		}
		args = append(args, "--network", spec)
	}
	return c.WithContainerRuntimeArgs(args).WaitForCompletion(m.dockerNetworks)
}

// isolation says which networks a service's listeners bind to, and which it
// joins only to call others.
type isolation struct {
	api   string   // its own API (API_LISTEN_HOST); "" is every interface
	fsc   []string // the listener behind an Inway (FSC_LISTEN_HOST), one per Inway
	calls []string
}

// isolate joins a service to its networks and binds its listeners there. When
// publishing it does nothing: the listeners then bind to every interface.
func (m *model) isolate(name string, c aspire.ContainerResource, i isolation) aspire.ContainerResource {
	if !m.runMode {
		return c
	}
	var networks []string
	if i.api != "" {
		networks = append(networks, i.api)
		c.WithEnvironment("API_LISTEN_HOST", m.aliasOn(i.api, name))
	}
	if len(i.fsc) > 0 {
		var hosts []string
		for _, n := range i.fsc {
			networks = append(networks, n)
			hosts = append(hosts, m.aliasOn(n, name))
		}
		c.WithEnvironment("FSC_LISTEN_HOST", strings.Join(hosts, ","))
	}
	return m.join(name, c, append(networks, i.calls...)...)
}

// network is one organisation and the resources that run on its network.
type network struct {
	org      string
	names    []string // resources by name
	prefixes []string // resources whose name starts with one of these, such as an FSC peer's "bd-"
}

// setNetworks gives each resource that runs on an organisation's network a
// "network" trait with that organisation (shown under Properties in the
// dashboard). Resources that belong to no organisation (demo tooling,
// monitoring, shared infrastructure, steps that act for two organisations)
// get none. It returns the resources that matched more than one network.
func (m *model) setNetworks(networks []network) []string {
	var conflicts []string
	for name, t := range m.resources {
		var found []string
		for _, n := range networks {
			match := slices.Contains(n.names, name)
			for _, prefix := range n.prefixes {
				match = match || strings.HasPrefix(name, prefix)
			}
			if match {
				found = append(found, n.org)
			}
		}
		if len(found) > 1 {
			conflicts = append(conflicts, name+" ("+strings.Join(found, ", ")+")")
		}
		if len(found) > 0 && t.trait != nil {
			t.trait("network", found[0])
		}
	}
	sort.Strings(conflicts)
	return conflicts
}

func (m *model) setHide(name string, hide func()) {
	t := m.resources[name]
	t.hide = hide
	m.resources[name] = t
}

// postgres adds a PostgreSQL server through Aspire's PostgreSQL integration:
// health check, credentials from parameters and databases created on start
// (see database). The data volume keeps the name the server had before, so
// existing data stays.
func (m *model) postgres(name, user string, password aspire.ParameterResource, tag, volume string) aspire.PostgresServerResource {
	opts := []aspire.AddPostgresOption{aspire.AddPostgresPassword(password)}
	if user != "" {
		opts = append(opts, aspire.AddPostgresUserName(m.b.AddParameter(name+"-user", aspire.AddParameterValue(user))))
	}
	pg := m.b.AddPostgres(name, opts...).
		WithImageTag(tag).
		WithDataVolume(aspire.DataVolumeName(volume))
	m.register(name, pg, offTheShelf,
		func(p aspire.Resource) { pg.WithParentRelationship(p) },
		func(tags []string, order int) { pg.WithTags(tags).WithDisplayOrder(order) })
	m.setTrait(name, func(n, v string) { pg.WithTrait(n, v) })
	m.containers = append(m.containers, namedContainer{name, func(a []string) { pg.WithContainerRuntimeArgs(a) }})
	return pg
}

// database adds a database on a server; Aspire creates it when the server
// is ready, unless it exists. Consumers WaitFor it.
func (m *model) database(server aspire.PostgresServerResource, name, databaseName string) aspire.PostgresDatabaseResource {
	db := server.AddDatabase(name, aspire.AddDatabaseDatabaseName(databaseName))
	m.register(name, db, offTheShelf,
		func(p aspire.Resource) { db.WithParentRelationship(p) },
		func(tags []string, order int) { db.WithTags(tags).WithDisplayOrder(order) })
	m.setTrait(name, func(n, v string) { db.WithTrait(n, v) })
	return db
}

// container adds a container from a published image.
func (m *model) container(name, image, tag string) aspire.ContainerResource {
	return m.trackContainer(name, m.b.AddContainer(name, image).WithImageTag(tag), offTheShelf)
}

// dockerfile adds a container built from a Dockerfile. An empty dockerfile
// means the Dockerfile in the context directory.
func (m *model) dockerfile(name, context, dockerfile string) aspire.ContainerResource {
	var opts []aspire.AddDockerfileOption
	if dockerfile != "" {
		opts = append(opts, aspire.AddDockerfileDockerfilePath(dockerfile))
	}
	return m.trackContainer(name, m.b.AddDockerfile(name, context, opts...), ownBuild)
}

// containerArgs sets a container's arguments, some of which may be
// parameters or reference expressions.
//
// WithArgs takes []string in the Go SDK by design: the object[] overload C#
// uses for strings, parameters and expressions is not exported to polyglot
// AppHosts (object[] is not ATS-compatible). Mixed arguments go through
// WithArgsCallback, with the same result as C#.
func (m *model) containerArgs(c aspire.ContainerResource, args ...any) aspire.ContainerResource {
	if plain, ok := allStrings(args); ok {
		return c.WithArgs(plain)
	}
	return c.WithArgsCallback(func(ctx aspire.CommandLineArgsCallbackContext) {
		addArgs(ctx, args)
	})
}

// addArgs adds the arguments one by one. An error panics: the SDK turns that
// into a failed callback, so Aspire does not start the resource. Logging it
// would start the resource with an argument missing.
func addArgs(ctx aspire.CommandLineArgsCallbackContext, args []any) {
	for _, a := range args {
		if err := ctx.Args().Add(argValue(a)); err != nil {
			panic(aspire.FormatError(err))
		}
	}
}

// executable adds a host process with plain string arguments.
func (m *model) executable(name, command, workingDirectory string, args ...string) aspire.ExecutableResource {
	if args == nil {
		// TODO(go-apphost/nil-args, microsoft/aspire#22569): AddExecutable leaves a nil args slice out
		// of the request, and the AppHost server then rejects the call with
		// "Missing required argument 'args'". An empty slice works.
		args = []string{}
	}
	e := m.b.AddExecutable(name, command, workingDirectory, args)
	m.register(name, e, setup,
		func(p aspire.Resource) { e.WithParentRelationship(p) },
		func(tags []string, order int) { e.WithTags(tags).WithDisplayOrder(order) })
	m.setHide(name, func() { e.WithHiddenOnCompletion() })
	m.setTrait(name, func(n, v string) { e.WithTrait(n, v) })
	return e
}

// executableArgs adds a host process whose arguments may include parameters
// or reference expressions (see containerArgs).
func (m *model) executableArgs(name, command, workingDirectory string, args ...any) aspire.ExecutableResource {
	if plain, ok := allStrings(args); ok {
		return m.executable(name, command, workingDirectory, plain...)
	}
	e := m.executable(name, command, workingDirectory)
	return e.WithArgsCallback(func(ctx aspire.CommandLineArgsCallbackContext) {
		addArgs(ctx, args)
	})
}

// nestUnder lists child under parent in the dashboard, when both exist.
func (m *model) nestUnder(child, parent string) {
	c, ok := m.resources[child]
	p, ok2 := m.resources[parent]
	if ok && ok2 {
		c.nest(p.handle)
	}
}

// argValue wraps a bare parameter in a reference expression.
//
// TODO(go-apphost/parameter-arg, microsoft/aspire#22570): a ParameterResource added to the arguments as
// is runs fine but breaks `aspire publish` ("Command line args must be
// strings" in publish-compose); wrapped in an expression it publishes as
// ${NAME}, as C# does.
func argValue(a any) any {
	if p, ok := a.(aspire.ParameterResource); ok {
		return aspire.RefExpr("%v", p)
	}
	return a
}

// alsoTag adds a second group's tag to a resource; it keeps the sort order
// of its own group.
func (m *model) alsoTag(name string, k kind) {
	if t, ok := m.resources[name]; ok {
		t.extra = append(t.extra, k)
		m.resources[name] = t
	}
}

// labelAll tags every resource with its group and sorts the groups in the
// dashboard: the services built from this repository first, then the
// components taken off the shelf, then monitoring, then the run-once setup
// steps. A child nested under a parent stays under it; the order applies
// among the top-level resources and among siblings.
func (m *model) labelAll() {
	groups := map[kind]struct {
		tag   string
		order int
	}{
		ownBuild:    {"own build", 300},
		offTheShelf: {"off the shelf", 200},
		monitoring:  {"monitoring", 100},
		setup:       {"setup", 0},
	}
	for name, t := range m.resources {
		// Setup steps leave the list once they succeed; a running or failed
		// one stays, and "Show hidden resources" brings them all back.
		if t.kind == setup && t.hide != nil && !m.keepVisible[name] {
			t.hide()
		}
		g := groups[t.kind]
		tags := []string{g.tag}
		for _, k := range t.extra {
			tags = append(tags, groups[k].tag)
		}
		t.label(tags, g.order)
	}
}

func allStrings(args []any) ([]string, bool) {
	out := make([]string, 0, len(args))
	for _, a := range args {
		s, ok := a.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func mkdirAll(path string) {
	if err := os.MkdirAll(path, 0o755); err != nil {
		log.Fatal(err)
	}
}

// checkNodeOnPath stops the AppHost when the first node or npm on PATH is
// older than minimumMajor, naming a newer one it can find (Homebrew, nvm,
// Volta, fnm) so the fix is a PATH change.
func checkNodeOnPath(minimumMajor int) {
	node, errNode := exec.LookPath("node")
	_, errNpm := exec.LookPath("npm")
	major := 0
	if errNode == nil && errNpm == nil {
		major = nodeMajor(node)
	}
	if major >= minimumMajor {
		return
	}
	found := "none was found on this machine; install one, for example `brew install node`"
	if dir := findNodeDir(minimumMajor); dir != "" {
		found = fmt.Sprintf("a new enough one is in %s; put that directory first on PATH (or remove the older node) and start `aspire run` again", dir)
	}
	first := "no node or npm"
	if errNode == nil {
		first = fmt.Sprintf("%s (major version %d)", node, major)
	}
	log.Fatalf("The frontends run `npm ci` with the first npm on PATH, which needs Node.js %d or newer (npm 11). "+
		"The first on PATH is %s; %s.", minimumMajor, first, found)
}

// nodeMajor returns the major version of a node binary, or 0.
func nodeMajor(node string) int {
	out, err := exec.Command(node, "--version").Output()
	if err != nil {
		return 0
	}
	version := strings.TrimPrefix(strings.TrimSpace(string(out)), "v")
	major, err := strconv.Atoi(strings.Split(version, ".")[0])
	if err != nil {
		return 0
	}
	return major
}

// findNodeDir returns a bin directory with a node of at least minimumMajor
// and an npm next to it: PATH, Homebrew, nvm, Volta, fnm.
func findNodeDir(minimumMajor int) string {
	home, _ := os.UserHomeDir()
	versions := func(root, suffix string) []string {
		entries, err := os.ReadDir(root)
		if err != nil {
			return nil
		}
		var dirs []string
		for _, e := range entries {
			if e.IsDir() {
				dirs = append(dirs, filepath.Join(root, e.Name(), suffix))
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
		return dirs
	}
	candidates := filepath.SplitList(os.Getenv("PATH"))
	candidates = append(candidates, "/opt/homebrew/opt/node/bin", "/opt/homebrew/bin", "/usr/local/opt/node/bin", "/usr/local/bin")
	if matches, _ := filepath.Glob("/opt/homebrew/opt/node@*"); matches != nil {
		for _, d := range matches {
			candidates = append(candidates, filepath.Join(d, "bin"))
		}
	}
	candidates = append(candidates, versions(filepath.Join(home, ".nvm/versions/node"), "bin")...)
	candidates = append(candidates, versions(filepath.Join(home, ".volta/tools/image/node"), "bin")...)
	candidates = append(candidates, versions(filepath.Join(home, ".local/share/fnm/node-versions"), "installation/bin")...)

	seen := map[string]bool{}
	for _, dir := range candidates {
		if dir == "" || seen[dir] {
			continue
		}
		seen[dir] = true
		node := filepath.Join(dir, "node")
		if fileExists(node) && fileExists(filepath.Join(dir, "npm")) && nodeMajor(node) >= minimumMajor {
			return dir
		}
	}
	return ""
}

// databaseURL is a connection URL whose password comes from a parameter,
// put together here so that no URL with a user and password stands in the
// source: scripts/check-safety.sh blocks those, as possibly real credentials.
func databaseURL(scheme, user string, password aspire.ParameterResource, rest string) *aspire.ReferenceExpression {
	return aspire.RefExpr(scheme+"://"+user+":%v@"+rest, password)
}
