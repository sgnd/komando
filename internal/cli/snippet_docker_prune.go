package cli

import (
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sgnd/komando/internal/capability"
	"github.com/sgnd/komando/internal/snippet"
)

// pruneItem is one thing a prune would remove.
type pruneItem struct {
	ID      string    `json:"id,omitempty"`
	Name    string    `json:"name"`
	Detail  string    `json:"detail,omitempty"` // image of a container, status
	Created time.Time `json:"created,omitzero"`
	Size    string    `json:"size,omitempty"`
	Bytes   int64     `json:"bytes"`
}

type prunePreview struct {
	Containers []pruneItem `json:"containers"`
	Images     []pruneItem `json:"images"`
	BuildCache string      `json:"build_cache,omitempty"` // docker builder du's reclaimable
	CacheBytes int64       `json:"build_cache_bytes"`
	TotalBytes int64       `json:"total_bytes"`
	Total      string      `json:"total"`
	DockerDF   []any       `json:"docker_df,omitempty"` // docker system df, for comparison
	Notes      []string    `json:"notes,omitempty"`
}

// prunePreviewResult is one host's preview as the docker-prune-preview
// snippet gives it: prunePreview's fields, in its order, behind the
// command line a prune would run.
type prunePreviewResult struct {
	WouldRun   string      `json:"would_run"`
	Containers []pruneItem `json:"containers"`
	Images     []pruneItem `json:"images"`
	BuildCache string      `json:"build_cache,omitempty"`
	CacheBytes int64       `json:"build_cache_bytes"`
	TotalBytes int64       `json:"total_bytes"`
	Total      string      `json:"total"`
	DockerDF   []any       `json:"docker_df,omitempty"`
	Notes      []string    `json:"notes,omitempty"`
}

// prunePreviewScript reads, without changing anything, what a prune would
// remove. Every docker command here only lists.
const prunePreviewScript = `v=$(docker version --format '{{.Server.APIVersion}}' 2>&1) || { rc=$?; echo "$v" >&2; exit $rc; }
echo "== api"; echo "$v"
echo "== containers"; docker container ls -a --no-trunc --size --filter status=exited --filter status=created --filter status=dead --format '{{json .}}' 2>&1
echo "== images"; docker image ls --no-trunc --format '{{json .}}' 2>&1
echo "== uses"; docker container ls -aq --no-trunc 2>/dev/null | xargs -r docker container inspect --format '{{.Id}} {{.Image}}' 2>&1
echo "== cache"; docker builder du 2>&1 | grep -iE '^(reclaimable|total):'
echo "== df"; docker system df --format '{{json .}}' 2>&1
true
`

// dockerTime reads docker's CreatedAt ("2026-10-01 10:00:00 +0200 CEST").
func dockerTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02 15:04:05 -0700 MST", "2006-01-02 15:04:05 -0700", time.RFC3339Nano} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

var sizeRe = regexp.MustCompile(`^([0-9.]+)\s*([kKMGTP]?i?B)`)

// dockerSize reads docker's sizes ("77.8MB", "1.2kB (virtual 80MB)",
// "0B"). Docker counts in powers of 1000.
func dockerSize(s string) int64 {
	m := sizeRe.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0
	}
	unit := strings.ToUpper(m[2])
	base := 1000.0
	if strings.Contains(unit, "I") {
		base = 1024
	}
	mult := 1.0
	switch unit[0] {
	case 'K':
		mult = base
	case 'M':
		mult = base * base
	case 'G':
		mult = base * base * base
	case 'T':
		mult = base * base * base * base
	case 'P':
		mult = base * base * base * base * base
	}
	return int64(f * mult)
}

func jsonRows(s string) []map[string]any {
	var rows []map[string]any
	for _, l := range lines(s) {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			rows = append(rows, m)
		}
	}
	return rows
}

// parsePrunePreview turns the preview script's output into what docker
// system prune would remove: the stopped containers, then the dangling
// images no remaining container uses, and the build cache docker says it
// can reclaim.
func parsePrunePreview(s string) prunePreview {
	m := sectionMap(s)
	p := prunePreview{Containers: []pruneItem{}, Images: []pruneItem{}}
	going := map[string]bool{}
	for _, r := range jsonRows(m["containers"]) {
		created := dockerTime(str(r["CreatedAt"]))
		size, _, _ := strings.Cut(str(r["Size"]), " (")
		it := pruneItem{ID: shortID(str(r["ID"])), Name: strings.TrimPrefix(str(r["Names"]), "/"), Detail: str(r["Image"]) + ", " + str(r["Status"]),
			Created: created, Size: size, Bytes: dockerSize(size)}
		going[str(r["ID"])] = true
		p.Containers = append(p.Containers, it)
	}
	used := map[string]bool{}
	for _, l := range lines(m["uses"]) {
		if id, img, ok := strings.Cut(l, " "); ok && !going[id] {
			used[img] = true
		}
	}
	for _, r := range jsonRows(m["images"]) {
		id := str(r["ID"])
		repo, tag := str(r["Repository"]), str(r["Tag"])
		dangling := repo == "<none>" && tag == "<none>"
		created := dockerTime(str(r["CreatedAt"]))
		if used[id] || !dangling {
			continue
		}
		name := repo + ":" + tag
		if dangling {
			name = "<none> (dangling)"
		}
		p.Images = append(p.Images, pruneItem{ID: shortID(id), Name: name, Created: created, Size: str(r["Size"]), Bytes: dockerSize(str(r["Size"]))})
	}
	for _, l := range lines(m["cache"]) {
		k, v, _ := strings.Cut(l, ":")
		if strings.EqualFold(strings.TrimSpace(k), "reclaimable") {
			p.BuildCache = strings.TrimSpace(v)
			p.CacheBytes = dockerSize(p.BuildCache)
		}
	}
	if p.BuildCache == "" {
		p.Notes = append(p.Notes, "the build cache size is unknown (docker builder du is not available)")
	}
	for _, r := range jsonRows(m["df"]) {
		p.DockerDF = append(p.DockerDF, r)
	}
	for _, list := range [][]pruneItem{p.Containers, p.Images} {
		for _, it := range list {
			p.TotalBytes += it.Bytes
		}
	}
	p.TotalBytes += p.CacheBytes
	p.Total = decimalBytes(p.TotalBytes)
	if len(p.Images) > 1 {
		p.Notes = append(p.Notes, "image sizes count shared layers in each image, so the space freed can be less than the total")
	}
	sort.SliceStable(p.Images, func(i, j int) bool { return p.Images[i].Bytes > p.Images[j].Bytes })
	return p
}

// decimalBytes writes a size the way docker does (powers of 1000: 2.8GB).
func decimalBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "kB", "MB", "GB", "TB"} {
		if f < 1000 || u == "TB" {
			if u == "B" {
				return strconv.FormatInt(n, 10) + "B"
			}
			return strconv.FormatFloat(f, 'f', 1, 64) + u
		}
		f /= 1000
	}
	return ""
}

func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// dockerPruneSnippets are the ready-made snippets of docker prune: the
// preview of the plain prune (design 2.1, rule 3.8: a preview that only
// reads is a read). They move with the host commands' package (M11).
// Written losses, decided by CLI-5: no preview of --older-than, --all or
// --volumes; no would_be_blocked (the real prune keeps its own guard); the
// normal output cap, not the preview's 8 MiB.
func dockerPruneSnippets() []snippet.Builtin {
	const line = "docker system prune -f"
	return []snippet.Builtin{{
		Name: "docker-prune-preview", Type: "host", Replaces: "docker prune --dry-run",
		Reader: "ContainersSheets.swift:14-100; Models/Docker.swift:235", Tier: capability.Read, Shape: "docker-prune-preview/1",
		Checks: []string{"TestParsePrunePreview", "TestDockerSize", "TestSnippetDockerPrunePreview"},
		Text:   map[snippet.Family]string{snippet.Unix: prunePreviewScript},
		Parse: func(res snippet.Output, _ snippet.Family) (any, error) {
			if res.ExitCode != 0 {
				return nil, dockerSnippetExit(res, "docker system df")
			}
			p := parsePrunePreview(res.Stdout)
			return prunePreviewResult{WouldRun: line, Containers: p.Containers, Images: p.Images, BuildCache: p.BuildCache,
				CacheBytes: p.CacheBytes, TotalBytes: p.TotalBytes, Total: p.Total, DockerDF: p.DockerDF, Notes: p.Notes}, nil
		},
	}}
}

// sectionMap joins the "== NAME" blocks of a script's output by name.
func sectionMap(s string) map[string]string {
	m := map[string]string{}
	name := ""
	for _, line := range strings.Split(s, "\n") {
		if n, ok := strings.CutPrefix(line, "== "); ok {
			name = n
			m[name] += ""
			continue
		}
		if name != "" {
			m[name] += line + "\n"
		}
	}
	return m
}

// lines are the non-empty lines of s, trimmed.
func lines(s string) []string {
	var res []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			res = append(res, l)
		}
	}
	return res
}
