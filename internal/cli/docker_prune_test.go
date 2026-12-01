package cli

import (
	"strings"
	"testing"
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
`

func TestParsePrunePreview(t *testing.T) {
	// every stopped container, the dangling images, the build cache
	p := parsePrunePreview(prunePreviewOut)
	if len(p.Containers) != 2 || len(p.Images) != 2 {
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
	// no builder du
	if p = parsePrunePreview(strings.Replace(prunePreviewOut, "Reclaimable:\t2.5GB", "", 1)); p.BuildCache != "" || p.CacheBytes != 0 {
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
}
