package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/driver"
)

func TestManifestEscalates(t *testing.T) {
	pod := func(spec string) string {
		return "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n" + spec
	}
	for name, c := range map[string]struct {
		yaml string
		esc  bool
	}{
		"configmap":          {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {kind: ClusterRoleBinding, hostPID: 'yes'}\n", false},
		"plain pod":          {pod("  containers: [{name: c, image: a, securityContext: {privileged: false, capabilities: {drop: [ALL]}}}]\n"), false},
		"hostNetwork false":  {pod("  hostNetwork: false\n  containers: [{name: c, image: a}]\n"), false},
		"clusterrolebinding": {"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: a}\n", true},
		"rolebinding":        {"apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: a}\n", true},
		"clusterrole":        {"apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: a}\n", true},
		"role":               {"apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nmetadata: {name: a}\n", true},
		"webhook":            {"apiVersion: admissionregistration.k8s.io/v1\nkind: MutatingWebhookConfiguration\nmetadata: {name: a}\n", true},
		"sa token":           {"apiVersion: v1\nkind: Secret\nmetadata: {name: a, annotations: {kubernetes.io/service-account.name: admin}}\ntype: kubernetes.io/service-account-token\n", true},
		"opaque secret":      {"apiVersion: v1\nkind: Secret\nmetadata: {name: a}\ntype: Opaque\n", false},
		"hostPID":            {pod("  hostPID: true\n  containers: [{name: c, image: a}]\n"), true},
		"hostIPC":            {pod("  hostIPC: true\n  containers: [{name: c, image: a}]\n"), true},
		"hostNetwork":        {pod("  hostNetwork: true\n  containers: [{name: c, image: a}]\n"), true},
		"privileged":         {pod("  containers: [{name: c, image: a, securityContext: {privileged: true}}]\n"), true},
		"init privileged":    {pod("  containers: [{name: c, image: a}]\n  initContainers: [{name: i, image: a, securityContext: {privileged: true}}]\n"), true},
		"cap add":            {pod("  containers: [{name: c, image: a, securityContext: {capabilities: {add: [SYS_ADMIN]}}}]\n"), true},
		"hostPath":           {pod("  volumes: [{name: h, hostPath: {path: /}}]\n  containers: [{name: c, image: a}]\n"), true},
		"procMount":          {pod("  containers: [{name: c, image: a, securityContext: {procMount: Unmasked}}]\n"), true},
		"cronjob":            {"apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: a}\nspec:\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          hostPID: true\n          containers: [{name: c, image: a}]\n", true},
		"list":               {"apiVersion: v1\nkind: List\nmetadata: {name: l}\nitems:\n- apiVersion: rbac.authorization.k8s.io/v1\n  kind: ClusterRoleBinding\n  metadata: {name: a}\n", true},
		"pv hostPath":        {"apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: a}\nspec:\n  hostPath: {path: /}\n", true},
		"pv local":           {"apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: a}\nspec:\n  capacity: {storage: 1Gi}\n  local: {path: /}\n", true},
		"hostProcess":        {pod("  containers: [{name: c, image: a, securityContext: {windowsOptions: {hostProcess: true}}}]\n"), true},
		"admission policy":   {"apiVersion: admissionregistration.k8s.io/v1alpha1\nkind: MutatingAdmissionPolicy\nmetadata: {name: a}\n", true},
		"psa privileged":     {"apiVersion: v1\nkind: Namespace\nmetadata: {name: a, labels: {pod-security.kubernetes.io/enforce: privileged}}\n", true},
		"psa spaced":         {"apiVersion: v1\nkind: Namespace\nmetadata: {name: a, labels: {pod-security.kubernetes.io/enforce: ' Privileged '}}\n", true},
		"psa restricted":     {"apiVersion: v1\nkind: Namespace\nmetadata: {name: a, labels: {pod-security.kubernetes.io/enforce: restricted}}\n", false},
		"psa baseline":       {"apiVersion: v1\nkind: Namespace\nmetadata: {name: a, labels: {pod-security.kubernetes.io/enforce: baseline}}\n", false},
		"ns no labels":       {"apiVersion: v1\nkind: Namespace\nmetadata: {name: a, labels: {team: x}}\n", false},
		"psa warn only":      {"apiVersion: v1\nkind: Namespace\nmetadata: {name: a, labels: {pod-security.kubernetes.io/warn: restricted}}\n", true},
		"hostPath as data":   {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {hostPath: /x, local: y}\n", false},
		"crd schema":         {"apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: a}\nspec:\n  versions:\n  - schema:\n      openAPIV3Schema:\n        properties:\n          hostPath: {type: string}\n", false},
		"second document":    {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n---\n" + pod("  hostPID: true\n  containers: [{name: c, image: a}]\n"), true},
	} {
		docs, err := splitYAML([]byte(c.yaml))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if why := manifestEscalatesIn(docs, ""); (why != "") != c.esc {
			t.Errorf("%s: escalates %q, want %v", name, why, c.esc)
		}
	}
}

// What was rated is what is sent: a manifest changed after the rating is
// read from the copy the command already holds.
func TestManifestReadOnce(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.yaml")
	plain := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"
	os.WriteFile(file, []byte(plain), 0o600)
	cl := newCall(tcl.io, nil)
	if risk, why := kubectlFileRisk(cl, []string{"apply", "-f", file}, driver.RiskWrite); risk != driver.RiskWrite || why != "" {
		t.Fatalf("plain file: %v %q", risk, why)
	}
	os.WriteFile(file, []byte("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: a}\n"), 0o600)
	b, err := readManifest(cl, file, false)
	if err != nil || string(b) != plain {
		t.Errorf("the run read the file again: %q %v", b, err)
	}
	// and the other way round: a file that escalates is rated so
	cl2 := newCall(tcl.io, nil)
	if risk, why := kubectlFileRisk(cl2, []string{"create", "--filename=" + file}, driver.RiskWrite); risk != driver.RiskDestructive || why == "" {
		t.Errorf("binding file: %v %q", risk, why)
	}
	// a file that is not there when it is rated stays not there for the
	// run: made a moment later, it would be sent unrated
	cl3 := newCall(tcl.io, nil)
	missing := filepath.Join(t.TempDir(), "later.yaml")
	if risk, _ := kubectlFileRisk(cl3, []string{"apply", "-f", missing}, driver.RiskWrite); risk != driver.RiskWrite {
		t.Errorf("missing file: %v", risk)
	}
	os.WriteFile(missing, []byte("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: a}\n"), 0o600)
	if b, err := readManifest(cl3, missing, false); err == nil || b != nil {
		t.Errorf("the run read a file that appeared after the rating: %q %v", b, err)
	}
	if got := classifyKubectl(tcl, []string{"create", "role", "r", "--verb=get", "--resource=pods"}); got != driver.RiskDestructive {
		t.Errorf("create role: %v", got)
	}
}

func TestComposeEscapes(t *testing.T) {
	svc := func(body string) string { return "services:\n  web:\n    image: nginx\n" + body }
	for name, c := range map[string]struct {
		yaml string
		esc  bool
	}{
		"plain":            {svc("    ports: ['80:80']\n    volumes: ['data:/var/lib/x', '/srv/site:/usr/share/nginx/html:ro']\nvolumes:\n  data: {}\n"), false},
		"localtime ro":     {svc("    volumes: ['/etc/localtime:/etc/localtime:ro']\n"), false},
		"root bind":        {svc("    volumes: ['/:/host']\n"), true},
		"docker socket":    {svc("    volumes:\n    - {type: bind, source: /var/run/docker.sock, target: /s}\n"), true},
		"etc writable":     {svc("    volumes: ['/etc:/e']\n"), true},
		"from environment": {svc("    volumes: ['${WHERE}:/h']\n"), true},
		"cap_add":          {svc("    cap_add: [SYS_ADMIN]\n"), true},
		"privileged":       {svc("    privileged: true\n"), true},
		"devices":          {svc("    devices: ['/dev/sda:/dev/sda']\n"), true},
		"pid host":         {svc("    pid: host\n"), true},
		"network_mode":     {svc("    network_mode: host\n"), true},
		"volume device":    {svc("    volumes: ['h:/h']\nvolumes:\n  h:\n    driver_opts: {type: none, o: bind, device: /}\n"), true},
		"host network":     {svc("    networks: [h]\nnetworks:\n  h: {external: true, name: host}\n"), true},
		"host network old": {svc("    networks: [host]\nnetworks:\n  host: {external: true}\n"), true},
		"overlay network":  {svc("    networks: [app]\nnetworks:\n  app: {driver: overlay}\n"), false},
		"secret from key":  {svc("    secrets: [k]\nsecrets:\n  k: {file: /root/.ssh/id_rsa}\n"), true},
		"config from etc":  {svc("    configs: [c]\nconfigs:\n  c: {file: /etc/shadow}\n"), true},
		"config from site": {svc("    configs: [c]\nconfigs:\n  c: {file: ./nginx.conf}\n"), false},
		"env_file":         {svc("    env_file: /root/.env\n"), true},
		"duplicate key":    {svc("    volumes: ['/:/h']\nx-a: 1\nx-a: 2\n"), true},
		"not yaml":         {"services: [1\n", true},
		"nfs volume":       {svc("    volumes: ['n:/n']\nvolumes:\n  n:\n    driver_opts: {type: nfs, o: addr=10.0.0.9, device: ':/export'}\n"), false},
	} {
		if why := composeEscapes([]byte(c.yaml)); (why != "") != c.esc {
			t.Errorf("%s: escapes %q, want %v", name, why, c.esc)
		}
	}
}

// manifestWhy is why manifestEscalatesIn rates yaml, as kubectl -n ns sends it.
func manifestWhy(t *testing.T, yaml, ns string) string {
	t.Helper()
	docs, err := splitYAML([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return manifestEscalatesIn(docs, ns)
}

// TestManifestRisk pins how a manifest is rated: which object is named, the
// namespace an object gets from kubectl's -n, and the fields that count.
func TestManifestRisk(t *testing.T) {
	deploy := func(meta, spec string) string {
		return "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a" + meta + "}\nspec:\n  template:\n    spec:\n" + spec + "      containers: [{name: c, image: a}]\n"
	}
	list := func(items string) string {
		return "apiVersion: v1\nkind: List\nmetadata: {name: l}\nitems:\n" + items
	}
	cm := "- apiVersion: v1\n  kind: ConfigMap\n  metadata: {name: c1}\n"
	podSA := func(field string) string {
		return "- apiVersion: v1\n  kind: Pod\n  metadata: {name: p}\n  spec:\n    " + field + "\n    containers: [{name: c, image: a}]\n"
	}
	for _, c := range []struct {
		name, yaml, ns string
		want           string // a part of the reason; "" for a manifest that is not rated up
	}{
		// a List is read item by item: a harmless one does not end the search
		{"list, escalating item last", list(cm + "- apiVersion: rbac.authorization.k8s.io/v1\n  kind: ClusterRoleBinding\n  metadata: {name: b}\n"), "", "clusterrolebinding/b gives rights in the whole cluster"},
		{"list, escalating item between", list(cm + "- apiVersion: rbac.authorization.k8s.io/v1\n  kind: Role\n  metadata: {name: r}\n" + cm), "", "role/r sets what a role may do"},
		{"list, harmless items only", list(cm + cm), "", ""},
		{"list in kube-system, account in a nested item", list(podSA("serviceAccountName: coredns")), "kube-system", "runs as coredns"},
		// the namespace an object gets: its own, else kubectl's -n
		{"-n kube-system, no namespace in the file", deploy("", "      serviceAccountName: coredns\n"), "kube-system", "runs as coredns, one of the cluster's own service accounts in kube-system"},
		{"the object's own kube-system beats -n default", deploy(", namespace: kube-system", "      serviceAccountName: coredns\n"), "default", "runs as coredns"},
		{"no -n, no namespace", deploy("", "      serviceAccountName: coredns\n"), "", ""},
		{"-n shop", deploy("", "      serviceAccountName: coredns\n"), "shop", ""},
		// the cluster's own service accounts in kube-system
		{"kube-system, serviceAccount (the old field)", deploy(", namespace: kube-system", "      serviceAccount: coredns\n"), "", "runs as coredns"},
		{"kube-system, the default account", deploy(", namespace: kube-system", "      serviceAccountName: default\n"), "", ""},
		{"kube-system, the default account (old field)", deploy(", namespace: kube-system", "      serviceAccount: default\n"), "", ""},
		{"kube-system, no account named", deploy(", namespace: kube-system", ""), "", ""},
		{"kube-system, an account name that is data", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: s, namespace: kube-system}\ndata: {serviceAccountName: coredns}\n", "", ""},
		{"shop, an account", deploy(", namespace: shop", "      serviceAccountName: shop-api\n"), "", ""},
		// aws-auth
		{"aws-auth, no namespace, -n kube-system", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: aws-auth}\n", "kube-system", "sets who may sign in to an EKS cluster"},
		{"aws-auth, no namespace, -n shop", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: aws-auth}\n", "shop", ""},
		{"another ConfigMap in kube-system", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: coredns, namespace: kube-system}\n", "", ""},
		{"a Secret named aws-auth in kube-system", "apiVersion: v1\nkind: Secret\nmetadata: {name: aws-auth, namespace: kube-system}\ntype: Opaque\n", "", ""},
		// a namespace is a Namespace only
		{"a Deployment with a pod-security warn label", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a, labels: {pod-security.kubernetes.io/warn: restricted}}\nspec: {template: {spec: {containers: [{name: c, image: a}]}}}\n", "", ""},
		{"a Namespace with a pod-security warn label", "apiVersion: v1\nkind: Namespace\nmetadata: {name: a, labels: {pod-security.kubernetes.io/warn: restricted}}\n", "", "sets pod-security labels without enforce"},
		// capabilities: a list that adds something, or a value that is not a list
		{"capabilities add ALL (a string)", deploy("", "      securityContext: {capabilities: {add: ALL}}\n"), "", "added capabilities"},
		{"capabilities add [] ", deploy("", "      securityContext: {capabilities: {add: []}}\n"), "", ""},
		{"capabilities add [NET_ADMIN]", deploy("", "      securityContext: {capabilities: {add: [NET_ADMIN]}}\n"), "", "added capabilities"},
		{"capabilities with no add", deploy("", "      securityContext: {capabilities: {drop: [ALL]}}\n"), "", ""},
	} {
		got := manifestWhy(t, c.yaml, c.ns)
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: rated %q, want %q", c.name, got, c.want)
		}
	}
}

// kubectlFileRisk rates the files after -f, only for a command that is not
// already a read or destructive, and leaves the rating alone for a file it
// cannot read or parse.
func TestManifestFileRisk(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	plain := write("plain.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n")
	priv := write("priv.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers: [{name: c, image: a, securityContext: {privileged: true}}]\n")
	sysDep := write("sys.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a}\nspec:\n  template:\n    spec:\n      serviceAccountName: coredns\n      containers: [{name: c, image: a}]\n")
	// a risky document, then one that does not parse
	broken := write("broken.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  hostPID: true\n  containers: [{name: c, image: a}]\n---\nkind: [\n")
	missing := filepath.Join(dir, "nowhere.yaml")
	for _, c := range []struct {
		name string
		args []string
		in   driver.Risk
		want driver.Risk
		why  string // a part of the reason; "" when the rating stays
	}{
		{"a write that sends a privileged pod", []string{"apply", "-f", priv}, driver.RiskWrite, driver.RiskDestructive, "privileged"},
		{"a read stays a read", []string{"get", "-f", priv}, driver.RiskRead, driver.RiskRead, ""},
		{"destructive stays destructive, with no reason added", []string{"delete", "-f", priv}, driver.RiskDestructive, driver.RiskDestructive, ""},
		{"a plain file", []string{"apply", "-f", plain}, driver.RiskWrite, driver.RiskWrite, ""},
		{"-n kube-system gives the file its namespace", []string{"apply", "-n", "kube-system", "-f", sysDep}, driver.RiskWrite, driver.RiskDestructive, "runs as coredns"},
		{"-n=kube-system", []string{"apply", "--namespace=kube-system", "-f", sysDep}, driver.RiskWrite, driver.RiskDestructive, "runs as coredns"},
		{"the last -n counts: kube-system", []string{"apply", "-n", "shop", "-n", "kube-system", "-f", sysDep}, driver.RiskWrite, driver.RiskDestructive, "runs as coredns"},
		{"the last -n counts: shop", []string{"apply", "-n", "kube-system", "-n", "shop", "-f", sysDep}, driver.RiskWrite, driver.RiskWrite, ""},
		{"no -n", []string{"apply", "-f", sysDep}, driver.RiskWrite, driver.RiskWrite, ""},
		{"a file that is not there, then a privileged one", []string{"apply", "-f", missing, "-f", priv}, driver.RiskWrite, driver.RiskDestructive, "privileged"},
		{"a harmless file, then a privileged one", []string{"apply", "-f", plain, "-f", priv}, driver.RiskWrite, driver.RiskDestructive, "privileged"},
		{"a file that does not parse leaves the rating", []string{"apply", "-f", broken}, driver.RiskWrite, driver.RiskWrite, ""},
		{"a broken file, then a privileged one", []string{"apply", "-f", broken, "-f", priv}, driver.RiskWrite, driver.RiskDestructive, "privileged"},
		{"words that do not parse leave the rating", []string{"apply", "-f"}, driver.RiskWrite, driver.RiskWrite, ""},
	} {
		got, why := kubectlFileRisk(newCall(tcl.io, nil), c.args, c.in)
		if got != c.want || c.why == "" && why != "" || !strings.Contains(why, c.why) {
			t.Errorf("%s: %v %q, want %v %q", c.name, got, why, c.want, c.why)
		}
	}
}

// TestComposeRisk pins the compose fields that hand a service its server.
func TestComposeRisk(t *testing.T) {
	svc := func(body string) string { return "services:\n  web:\n    image: nginx\n" + body }
	for _, c := range []struct {
		name, yaml string
		want       string // a part of the reason; "" for a file that is not rated up
	}{
		{"cap_add ALL (a string)", svc("    cap_add: ALL\n"), "sets cap_add"},
		{"cap_add []", svc("    cap_add: []\n"), ""},
		{"cap_add one", svc("    cap_add: [NET_ADMIN]\n"), "sets cap_add"},
		{"devices []", svc("    devices: []\n"), ""},
		{"devices a string", svc("    devices: /dev/sda\n"), "sets devices"},
		{"include", "include: [other.yml]\nservices:\n  web: {image: nginx}\n", "includes other compose files"},
		{"no include", "services:\n  web: {image: nginx}\n", ""},
		{"env_file, a relative file", svc("    env_file: .env\n"), ""},
		{"env_file, a relative file in a folder", svc("    env_file: ./prod/app.env\n"), ""},
		{"env_file, a list of relative files", svc("    env_file: [a.env, b.env]\n"), ""},
		{"env_file, home", svc("    env_file: ~/.secrets\n"), "reads the server file ~/.secrets"},
		{"env_file, a variable", svc("    env_file: ${ENVS}/a.env\n"), "reads the server file"},
		{"env_file, root's folder", svc("    env_file: /root/.env\n"), "reads the server file /root/.env"},
		{"env_file, a folder of the app", svc("    env_file: /srv/app.env\n"), ""},
		{"env_file, /etc is read only", svc("    env_file: /etc/app.env\n"), ""},
		{"env_file list, home", svc("    env_file: [a.env, ~/.ssh/x]\n"), "reads the server file ~/.ssh/x"},
		{"env_file list, a path map", svc("    env_file:\n    - path: a.env\n    - path: /root/x\n"), "reads the server file /root/x"},
		{"env_file list, a map with no path", svc("    env_file:\n    - required: false\n"), ""},
		{"env_file, not a string or a list", svc("    env_file: 5\n"), ""},
		// /etc is above /etc/shadow, so it counts even read only: the folders
		// that count only when written are /usr, /opt, /boot and the like
		{"volume /etc, read only, is still the server's", svc("    volumes: ['/etc:/e:ro']\n"), "mounts the server folder /etc"},
		{"volume /usr/share/x:ro has no destination, so it is writable", svc("    volumes: ['/usr/share/x:ro']\n"), "mounts the server folder /usr/share/x"},
		{"volume read only", svc("    volumes: ['/usr/share/x:/x:ro']\n"), ""},
		{"volume read only, an option list", svc("    volumes: ['/usr/share/x:/x:ro,z']\n"), ""},
		{"volume readonly", svc("    volumes: ['/usr/share/x:/x:readonly']\n"), ""},
		{"volume, options that are not ro", svc("    volumes: ['/usr/share/x:/x:z']\n"), "mounts the server folder /usr/share/x"},
		{"volume, no options", svc("    volumes: ['/usr/share/x:/x']\n"), "mounts the server folder /usr/share/x"},
		{"volume, long form read only", svc("    volumes: [{type: bind, source: /usr/share/x, target: /x, read_only: true}]\n"), ""},
		{"volume, long form writable", svc("    volumes: [{type: bind, source: /usr/share/x, target: /x}]\n"), "mounts the server folder /usr/share/x"},
	} {
		got := composeEscapes([]byte(c.yaml))
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: rated %q, want %q", c.name, got, c.want)
		}
	}
}

// composeStrings reads env_file's forms: one string, a list of strings, or a
// list of {path: ...} maps; anything else gives nothing.
func TestComposeStrings(t *testing.T) {
	for _, c := range []struct {
		name string
		in   any
		want []string
	}{
		{"nothing", nil, nil},
		{"a string", "a.env", []string{"a.env"}},
		{"a list of strings", []any{"a.env", "~/b"}, []string{"a.env", "~/b"}},
		{"a list of path maps", []any{map[string]any{"path": "/x"}, map[string]any{"path": "y", "required": false}}, []string{"/x", "y"}},
		{"a map with no path", []any{"a", map[string]any{"required": true}}, []string{"a", ""}},
		{"a list with a number", []any{5}, []string{""}},
		{"a number", 5, nil},
		{"a map", map[string]any{"path": "/x"}, nil},
	} {
		if got := composeStrings(c.in); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// C113 (b): manifests that hand out rights through a controller, a
// cluster's own service accounts or EKS's user map need
// --allow-dangerous, as RBAC objects do.
func TestManifestEscalatesC113(t *testing.T) {
	for name, c := range map[string]struct {
		yaml string
		esc  bool
	}{
		"k3s HelmChart":       {"apiVersion: helm.cattle.io/v1\nkind: HelmChart\nmetadata: {name: a, namespace: kube-system}\nspec: {chart: x}\n", true},
		"argo Application":    {"apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: a}\nspec: {}\n", true},
		"argo ApplicationSet": {"apiVersion: argoproj.io/v1alpha1\nkind: ApplicationSet\nmetadata: {name: a}\n", true},
		"argo AppProject":     {"apiVersion: argoproj.io/v1alpha1\nkind: AppProject\nmetadata: {name: a}\n", true},
		"flux Kustomization":  {"apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: a}\n", true},
		"flux HelmRelease":    {"apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: a}\n", true},
		"other Application":   {"apiVersion: app.k8s.io/v1beta1\nkind: Application\nmetadata: {name: a}\n", false},
		"kustomize file kind": {"apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nmetadata: {name: a}\n", false},
		"aws-auth":            {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: aws-auth, namespace: kube-system}\ndata: {mapRoles: x}\n", true},
		"aws-auth elsewhere":  {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: aws-auth, namespace: shop}\n", false},
		"kube-system SA pod":  {"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a, namespace: kube-system}\nspec:\n  template:\n    spec:\n      serviceAccountName: clusterrole-aggregation-controller\n      containers: [{name: c, image: a}]\n", true},
		"app SA pod":          {"apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a, namespace: shop}\nspec:\n  template:\n    spec:\n      serviceAccountName: shop-api\n      containers: [{name: c, image: a}]\n", false},
	} {
		docs, err := splitYAML([]byte(c.yaml))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if why := manifestEscalatesIn(docs, ""); (why != "") != c.esc {
			t.Errorf("%s: escalates %q, want %v", name, why, c.esc)
		}
	}
}

// Review round: kube-system given with -n, aws-auth made with create
// configmap, and Argo Workflows.
func TestC113ReviewRound(t *testing.T) {
	dir := t.TempDir()
	f := dir + "/dep.yaml"
	os.WriteFile(f, []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a}\nspec:\n  template:\n    spec:\n      serviceAccountName: clusterrole-aggregation-controller\n      containers: [{name: c, image: a}]\n"), 0o600)
	if risk, _ := kubectlFileRisk(newCall(tcl.io, nil), []string{"apply", "-n", "kube-system", "-f", f}, driver.RiskWrite); risk != driver.RiskDestructive {
		t.Errorf("-n kube-system: %v", risk)
	}
	if got := classifyKubectl(tcl, strings.Fields("create configmap aws-auth -n kube-system --from-literal=mapRoles=x")); got != driver.RiskDestructive {
		t.Errorf("create configmap aws-auth: %v", got)
	}
	docs, _ := splitYAML([]byte("apiVersion: argoproj.io/v1alpha1\nkind: Workflow\nmetadata: {name: w}\n"))
	if manifestEscalatesIn(docs, "") == "" {
		t.Error("argo Workflow")
	}
}

// Second review: aws-auth with no namespace of its own (the context's may
// be kube-system), and create configmap in every word order.
func TestAwsAuthForms(t *testing.T) {
	docs, _ := splitYAML([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: aws-auth}\ndata: {mapRoles: x}\n"))
	if manifestEscalatesIn(docs, "") == "" {
		t.Error("aws-auth without a namespace")
	}
	for _, cmd := range []string{"create cm aws-auth", "create configmap -n kube-system aws-auth", "create configmap --namespace=kube-system aws-auth --from-literal=a=b"} {
		if got := classifyKubectl(tcl, strings.Fields(cmd)); got != driver.RiskDestructive {
			t.Errorf("%s: %v", cmd, got)
		}
	}
}

// komando rates the file it reads, so a file that pulls in another one,
// or leaves a risky field to a variable, counts as one it cannot check.
func TestComposeEscapesFailsClosed(t *testing.T) {
	for name, c := range map[string]struct {
		yaml string
		esc  bool
	}{
		"include":           {"include: [other.yml]\nservices:\n  web: {image: nginx}\n", true},
		"include long form": {"include:\n  - path: other.yml\n", true},
		"extends file":      {"services:\n  web:\n    extends: {file: base.yml, service: web}\n", true},
		"extends same file": {"services:\n  base: {image: nginx}\n  web:\n    extends: {service: base}\n", false},
		"privileged var":    {"services:\n  web:\n    image: nginx\n    privileged: ${PRIV}\n", true},
		"privileged false":  {"services:\n  web:\n    image: nginx\n    privileged: false\n", false},
		"image var":         {"services:\n  web:\n    image: nginx:${TAG}\n", false},
	} {
		if why := composeEscapes([]byte(c.yaml)); (why != "") != c.esc {
			t.Errorf("%s: %q, want escapes=%v", name, why, c.esc)
		}
	}
}
