package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// recorded from docker 27 (API 1.47), trimmed
const prunePreviewOut = `== api
1.47
== containers
{"Command":"\"sh\"","CreatedAt":"2026-09-01 10:00:00 +0000 UTC","ID":"aaa111aaa111aaa111","Image":"busybox","Names":"old_job","Size":"12.3kB (virtual 4.26MB)","State":"exited","Status":"Exited (0) 2 months ago"}
{"Command":"\"node\"","CreatedAt":"2026-11-04 09:00:00 +0000 UTC","ID":"bbb222bbb222bbb222","Image":"shop/api:2","Names":"new_job","Size":"1.5MB (virtual 200MB)","State":"exited","Status":"Exited (1) 1 day ago"}
== images
{"Containers":"N/A","CreatedAt":"2026-08-01 12:00:00 +0200 CEST","ID":"sha256:dangling1dangling1","Repository":"<none>","Tag":"<none>","Size":"150MB"}
{"Containers":"N/A","CreatedAt":"2026-11-03 12:00:00 +0200 CEST","ID":"sha256:dangling2dangling2","Repository":"<none>","Tag":"<none>","Size":"80MB"}
{"Containers":"N/A","CreatedAt":"2026-07-01 12:00:00 +0000 UTC","ID":"sha256:busyboxbusybox","Repository":"busybox","Tag":"latest","Size":"4.26MB"}
{"Containers":"N/A","CreatedAt":"2026-06-01 12:00:00 +0000 UTC","ID":"sha256:nginxnginxnginx","Repository":"nginx","Tag":"1.27","Size":"1.2GB"}
{"Containers":"N/A","CreatedAt":"2026-05-01 12:00:00 +0000 UTC","ID":"sha256:oldtaggedold","Repository":"shop/api","Tag":"1","Size":"300MB"}
== uses
aaa111aaa111aaa111 sha256:busyboxbusybox
bbb222bbb222bbb222 sha256:apiapiapi
ccc333ccc333ccc333 sha256:nginxnginxnginx
== cache
Reclaimable:	2.5GB
Total:		3GB
== df
{"Active":"1","Reclaimable":"1.7GB (70%)","Size":"2.4GB","TotalCount":"5","Type":"Images"}
== volumes
{"Driver":"local","Labels":"com.docker.volume.anonymous=","Name":"3f9a0anon","Scope":"local"}
{"Driver":"local","Labels":"","Name":"pgdata","Scope":"local"}
== volume-sizes
VOLUME NAME   LINKS     SIZE
3f9a0anon     0         64MB
pgdata        0         5GB
== volume-created
3f9a0anon 2026-09-01T10:00:00Z
pgdata 2026-01-01T10:00:00+02:00

`

func TestParsePrunePreview(t *testing.T) {
	now := time.Date(2026, 11, 5, 0, 0, 0, 0, time.UTC)

	// plain prune: every stopped container, dangling images, build cache
	p := parsePrunePreview(prunePreviewOut, pruneOpts{}, now)
	if len(p.Containers) != 2 || len(p.Images) != 2 || p.Volumes != nil {
		t.Fatalf("got %+v", p)
	}
	if p.Images[0].Name != "<none> (dangling)" || p.Images[0].Bytes != 150_000_000 {
		t.Errorf("images %+v", p.Images)
	}
	want := int64(12_300 + 1_500_000 + 150_000_000 + 80_000_000 + 2_500_000_000)
	if p.TotalBytes != want || p.CacheBytes != 2_500_000_000 {
		t.Errorf("total %d, want %d", p.TotalBytes, want)
	}
	if len(p.DockerDF) != 1 {
		t.Errorf("df %v", p.DockerDF)
	}

	// --older-than 30d --all: the new container and the new dangling image
	// stay; busybox goes with old_job; nginx stays (a running container uses it)
	p = parsePrunePreview(prunePreviewOut, pruneOpts{olderThan: 30 * 24 * time.Hour, all: true}, now)
	var names []string
	for _, c := range p.Containers {
		names = append(names, c.Name)
	}
	if strings.Join(names, ",") != "old_job" {
		t.Errorf("containers %v", names)
	}
	names = nil
	for _, i := range p.Images {
		names = append(names, i.Name)
	}
	if strings.Join(names, ",") != "shop/api:1,<none> (dangling),busybox:latest" {
		t.Errorf("images %v", names)
	}

	// --volumes on docker 23+: only the anonymous volume
	p = parsePrunePreview(prunePreviewOut, pruneOpts{volumes: true}, now)
	if len(p.Volumes) != 1 || p.Volumes[0].Name != "3f9a0anon" || p.Volumes[0].Bytes != 64_000_000 {
		t.Errorf("volumes %+v", p.Volumes)
	}
	old := strings.Replace(prunePreviewOut, "1.47", "1.41", 1)
	if p = parsePrunePreview(old, pruneOpts{volumes: true}, now); len(p.Volumes) != 2 || len(p.Notes) == 0 {
		t.Errorf("old docker removes named volumes too: %+v", p)
	}
	// --volumes --older-than: only volumes made before the cut-off; one of
	// unknown age is kept
	young := strings.Replace(prunePreviewOut, "3f9a0anon 2026-09-01T10:00:00Z", "3f9a0anon 2026-11-04T10:00:00Z", 1)
	if p = parsePrunePreview(young, pruneOpts{volumes: true, olderThan: 30 * 24 * time.Hour}, now); len(p.Volumes) != 0 {
		t.Errorf("a young volume stays: %+v", p.Volumes)
	}
	if p = parsePrunePreview(prunePreviewOut, pruneOpts{volumes: true, olderThan: 30 * 24 * time.Hour}, now); len(p.Volumes) != 1 || p.Volumes[0].Created.IsZero() {
		t.Errorf("an old volume goes: %+v", p.Volumes)
	}
	unknown := strings.Replace(prunePreviewOut, "3f9a0anon 2026-09-01T10:00:00Z\n", "", 1)
	if p = parsePrunePreview(unknown, pruneOpts{volumes: true, olderThan: 30 * 24 * time.Hour}, now); len(p.Volumes) != 0 {
		t.Errorf("a volume of unknown age stays: %+v", p.Volumes)
	}
	// no builder du
	if p = parsePrunePreview(strings.Replace(prunePreviewOut, "Reclaimable:\t2.5GB", "", 1), pruneOpts{}, now); p.BuildCache != "" || p.CacheBytes != 0 {
		t.Errorf("cache %+v", p)
	}
}

func TestDockerSize(t *testing.T) {
	for in, want := range map[string]int64{"0B": 0, "12.3kB": 12_300, "77.8MB": 77_800_000, "1.2GB (virtual 2GB)": 1_200_000_000, "1KiB": 1024, "": 0, "N/A": 0} {
		if got := dockerSize(in); got != want {
			t.Errorf("%q: %d, want %d", in, got, want)
		}
	}
	if decimalBytes(2_954_272_300) != "3.0GB" || decimalBytes(999) != "999B" || decimalBytes(12_300) != "12.3kB" {
		t.Error(decimalBytes(2_954_272_300), decimalBytes(999), decimalBytes(12_300))
	}
	if goDuration(30*24*time.Hour) != "720h" || goDuration(90*time.Minute) != "90m" {
		t.Error(goDuration(30*24*time.Hour), goDuration(90*time.Minute))
	}
}

// A dry run with --volumes has "volumes" even when no volume would go;
// without --volumes the key is absent.
func TestPrunePreviewEmptyVolumes(t *testing.T) {
	for _, volumes := range []bool{true, false} {
		b, err := json.Marshal(parsePrunePreview("== api\n1.45\n", pruneOpts{volumes: volumes}, time.Now()))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(string(b), `"volumes":[]`); got != volumes {
			t.Errorf("--volumes=%v: %s", volumes, b)
		}
	}
}
