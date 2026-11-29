package policy

import (
	"strings"
	"testing"
)

// The tests in this file kill mutants that mutation testing (make mutation,
// docs/design/mutation-testing.md) found alive in carried_docker.go: each
// line is a docker command, its rating ("" for none), and what it pins.
func TestDockerRatingPinned(t *testing.T) {
	for _, c := range []struct{ cmd, want, why string }{
		// words that never rate
		{"", "", "no words"},
		{"ps", "", "a read"},
		{"version", "", "a read"},
		{"pull alpine", "", "a pull changes no container"},
		{"logs rm", "", "a read is not a delete, even of a container named rm"},
		{"ps prune", "", "a read is not a prune"},
		{"container ls", "", "a group's read"},
		{"network ls", "", "a group's read"},
		{"run alpine echo hi", "", "a run without a flag that escapes"},
		{"exec web ls", "", "exec is rated by what it runs"},
		{"compose up -d", "", "compose up"},
		{"container run alpine echo", "", "container run without an escape"},
		// container run/create/exec/cp read as the verb after container
		{"container run --privileged alpine", "host", "container run is a run"},
		{"container create --pid=host alpine", "host", "container create is a create"},
		{"container cp a web:/x", "host", "container cp is a cp"},
		{"cp a web:/x", "host", "cp writes into a container"},
		// flags after -- belong to the container's command
		{"run alpine -- --privileged", "", "after -- is the container's command"},
		{"run alpine -- --pid=host", "", "after -- is the container's command"},
		{"service update web -- --replicas=0", "", "after -- is the command"},
		// words that are not flags are never read as volumes
		{"run alpine echo dv/:/h", "", "a plain word is no volume"},
		// short flags, glued and separate
		{"run -v/:/h alpine", "host", "-v glued to its value"},
		{"run -itv/:/h alpine", "host", "-v after short flags"},
		{"run -v=/:/h alpine", "host", "-v= value"},
		{"run -v /:/h alpine", "host", "-v separate"},
		{"run -it alpine", "", "short flags without a value"},
		{"run -d alpine", "", "-d"},
		{"run -n alpine", "", "another flag, whose value this is"},
		// a flag with no value
		{"run alpine --mount", "", "no value: no mount"},
		{"run alpine --pid", "", "no value: no namespace"},
		// namespaces
		{"run --network bridge alpine", "", "bridge is not the host"},
		{"run --network=none alpine", "", "none is not the host"},
		{"run --ipc container:web alpine", "", "only --pid joins a container's processes"},
		{"run --pid container:web alpine", "host", "another container's processes"},
		{"run --net host alpine", "host", "the host network"},
		{"run --uts=HOST alpine", "host", "host in any case"},
		// bind volumes
		{"run -v /etc:/x:ro alpine", "host", "a folder above the keys and sockets counts even read-only"},
		{"run -v /opt:/x:ro alpine", "", "a read-only system folder"},
		{"run -v /opt:/x alpine", "host", "a writable system folder"},
		{"run -v /opt:ro alpine", "host", "the second part is the destination, never the options"},
		{"run -v data:/x alpine", "", "a named volume"},
		{"run -v /home:/x alpine", "host", "the folder of all homes"},
		{"run -v /home/alice:/x alpine", "host", "a home"},
		{"run -v /home/alice/project:/x alpine", "", "a folder inside a home"},
		{"run -v /srv/app:/x alpine", "", "an app folder"},
		// --mount
		{"run --mount type=volume,source=data,target=/x alpine", "", "a named volume mount"},
		{"run --mount type=bind,source=/opt,target=/x,readonly alpine", "", "readonly alone is read-only"},
		{"run --mount type=bind,source=/opt,target=/x,readonly=true alpine", "", "readonly=true"},
		{"run --mount type=bind,source=/opt,target=/x,readonly=false alpine", "host", "readonly=false is writable"},
		{"run --mount type=bind,source=/opt,target=/x,ro=1 alpine", "", "ro=1"},
		// volume create
		{"volume create data", "", "a plain volume"},
		{"volume create --opt device=/etc --opt type=none --opt o=bind data", "host", "a volume that is a host folder"},
		{"volume create -o device=/etc data", "host", "-o"},
		{"volume create -odevice=/etc data", "host", "-o glued"},
		{"volume create --opt=device=/etc data", "host", "--opt="},
		{"volume create --opt device=/srv/data data", "", "an app folder"},
		{"volume create -- --opt device=/etc", "", "after --"},
		// services
		{"service update --image nginx web", "", "an update that is not a scale"},
		{"service update --replicas 0 web", "kill", "scale to zero"},
		{"service update --replicas=0 web", "kill", "scale to zero"},
		{"service update --replicas 2 web", "", "a count above zero"},
		{"service scale web=0", "kill", "scale to zero"},
		// compose
		{"compose down", "", "down only stops"},
		{"compose down -v", "rm", "down -v deletes volumes"},
		{"compose rm", "rm", "compose rm"},
		{"compose kill", "kill", "compose kill"},
		{"compose cp a web:/x", "host", "compose cp"},
		{"compose run --privileged app sh", "host", "compose run that escapes"},
		{"compose run app sh", "", "compose run that does not"},
	} {
		t.Run(c.why+": "+c.cmd, func(t *testing.T) {
			if got := DockerRating(strings.Fields(c.cmd)); got != c.want {
				t.Errorf("DockerRating(%q) = %q, want %q (%s)", c.cmd, got, c.want, c.why)
			}
		})
	}
}
