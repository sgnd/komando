package cli

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/sgnd/komando/internal/cli/kit/term"
	"github.com/sgnd/komando/internal/inventory"
	"github.com/sgnd/komando/internal/kube"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// cp copies between this computer and a pod with tar in the container,
// as kubectl cp does (the container needs tar).
func (r *kctlRun) cp() error {
	if len(r.a.pos) != 2 {
		return kfail("cp needs SRC DST, one of them POD:PATH")
	}
	src, dst := r.a.pos[0], r.a.pos[1]
	podOf := func(s string) (string, string, bool) {
		// C:\data on Windows is a path here, as kubectl cp takes it, not pod C
		if strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") || !strings.Contains(s, ":") || filepath.VolumeName(s) != "" {
			return "", "", false
		}
		p, path, _ := strings.Cut(s, ":")
		if _, after, ok := strings.Cut(p, "/"); ok { // NAMESPACE/POD
			p = after
		}
		return p, path, true
	}
	c := r.a.val("container")
	if pod, rpath, ok := podOf(src); ok {
		tarball := &capBuffer{max: maxPodCopy}
		var errb bytes.Buffer
		rpath = path.Clean(rpath) // "/data/" is /data, "/x/.." is /
		if err := podNameOK(r.cl, rpath); err != nil {
			return err // named like a secret: stop before the pod is read, as download does
		}
		dir, base := path.Dir(rpath), path.Base(rpath)
		err := r.k.Exec(r.ctx, kube.ExecOptions{Namespace: r.ns(), Pod: pod, Container: c, Command: []string{"tar", "cf", "-", "-C", dir, "--", base}, Stdout: tarball, Stderr: &limitWriter{w: &errb, n: podErrMax}})
		if tarball.over {
			return kstop(out.Errf(out.ExitConflict, "FILE_TOO_LARGE",
				"copy a smaller part, or pack it smaller in the pod first: `komando cluster kubernetes raw NAME --write -- exec POD -- gzip PATH`",
				"%s:%s is more than %s; komando holds a copy from a pod in memory, and stopped", pod, rpath, term.HumanBytes(maxPodCopy)))
		}
		if err != nil {
			return kfail("%s %s", strings.TrimSpace(errb.String()), err)
		}
		return untarTo(r.cl, tarball.Bytes(), dst, base)
	}
	if pod, rpath, ok := podOf(dst); ok {
		var tarball bytes.Buffer
		if err := tarFrom(r.cl, src, path.Base(rpath), &tarball); err != nil {
			return kwrap(err)
		}
		var errb bytes.Buffer
		err := r.k.Exec(r.ctx, kube.ExecOptions{Namespace: r.ns(), Pod: pod, Container: c, Command: []string{"tar", "xf", "-", "-C", path.Dir(rpath)},
			Stdin: &tarball, Stderr: &limitWriter{w: &errb, n: podErrMax}})
		if err != nil {
			return kfail("%s %s", strings.TrimSpace(errb.String()), err)
		}
		return nil
	}
	return kfail("name a pod in SRC or DST as POD:PATH")
}

// maxPodCopy is the most a copy from a pod brings: the tar stream is held
// in memory (untarTo checks every name before it writes any), so a pod
// must not be able to fill this computer's memory.
const maxPodCopy = 512 << 20

// podErrMax is the most of tar's error output in a pod komando keeps for
// the message: the pod decides how much it writes.
const podErrMax = 64 << 10

// capBuffer takes at most max bytes: past that it stops the copy (the
// writer's error ends the stream) and says so. It holds its bytes.Buffer as a
// field, not embedded: an embedded one would give it the buffer's ReadFrom,
// which io.Copy takes before Write, and the cap would never hold.
type capBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (b *capBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.max {
		b.over = true
		return 0, errors.New("too large")
	}
	return b.buf.Write(p)
}

func (b *capBuffer) Bytes() []byte { return b.buf.Bytes() }
func (b *capBuffer) Len() int      { return b.buf.Len() }

// untarTo writes the tar stream (made by tar in the container, so the
// container picks every name in it) under dst; base is the copied name, so
// a single file can land at dst itself. Every entry must be base or lie
// under it, and land inside dst: one that does not is refused before
// anything is written, as is one inside a .git folder. Links and devices
// are skipped, like kubectl cp; a file gets the tar's mode without setuid,
// setgid or world-write. For an AI agent a file copies as an SFTP download
// does (fetchMasked): a file that is a secret by name is refused, a text
// file is masked before it is written, and a binary or larger one that
// holds a vault value is refused; all of it before anything is written.
//
// The container also picks every size. The cap on the stream (capBuffer)
// does not bound what the entries unpack to: a sparse entry of a few
// hundred bytes names a file of any size. So a sparse entry is refused
// and the files together may hold no more than maxPodCopy.
func untarTo(cl *call, tarball []byte, dst, base string) error {
	return untarLimit(cl, tarball, dst, base, maxPodCopy)
}

func untarLimit(cl *call, tarball []byte, dst, base string, max int64) error {
	tooLarge := func() error {
		return kstop(out.Errf(out.ExitConflict, "FILE_TOO_LARGE", "copy a smaller part of it", "the copy is more than %s", term.HumanBytes(max)))
	}
	left := max
	root, err := filepath.Abs(dst)
	if err != nil {
		return kfail("%v", err)
	}
	dstIsDir := false
	if fi, err := os.Stat(root); err == nil && fi.IsDir() {
		dstIsDir = true
	}
	type entry struct {
		target string
		dir    bool
		mode   os.FileMode
		data   []byte
	}
	var plan []entry
	tr := tar.NewReader(bytes.NewReader(tarball))
	for first := true; ; first = false {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return kfail("%v", err)
		}
		if h.Typeflag != tar.TypeDir && h.Typeflag != tar.TypeReg {
			plan = append(plan, entry{}) // skipped, but keeps the count for pass two
			continue
		}
		rel, ok := tarRel(h.Name, base)
		target := filepath.Join(root, filepath.FromSlash(rel))
		if ok && rel == "" && h.Typeflag == tar.TypeReg && first && dstIsDir {
			target = filepath.Join(root, base) // one file into a folder: keep its name
		}
		r, err := filepath.Rel(root, target)
		if !ok || err != nil || r != "." && !filepath.IsLocal(r) {
			return kfail("refusing %q: it would land outside %s", h.Name, dst)
		}
		if gitPath(r) { // git refuses to check out .git too: its config and hooks run commands
			return kfail("refusing %q: komando does not write into a .git folder", h.Name)
		}
		if link := symlinkOn(root, r); link != "" { // a link already there could lead out
			return kfail("refusing %q: %s is a symbolic link", h.Name, link)
		}
		e := entry{target: target, dir: h.Typeflag == tar.TypeDir, mode: os.FileMode(h.Mode)}
		if !e.dir {
			if err := podNameOK(cl, path.Clean(h.Name)); err != nil { // the name that is written: app/.env/. is app/.env
				return err
			}
			for k := range h.PAXRecords {
				if strings.HasPrefix(k, "GNU.sparse.") {
					return kfail("refusing %q: it is a sparse file, which unpacks to more than was sent", h.Name)
				}
			}
			if h.Size > left {
				return tooLarge()
			}
			if e.data, err = io.ReadAll(io.LimitReader(tr, left+1)); err != nil {
				return kfail("%v", err)
			}
			if left -= int64(len(e.data)); left < 0 {
				return tooLarge()
			}
			if e.data, err = podFileMasked(cl, h.Name, e.data); err != nil {
				return err
			}
		}
		plan = append(plan, e)
	}
	for _, e := range plan {
		if err := guardLocalWrite(cl, e.target); err != nil {
			return err
		}
		switch {
		case e.target == "":
		case e.dir:
			if err := os.MkdirAll(e.target, 0o755); err != nil {
				return kfail("%v", err)
			}
		default:
			if err := os.MkdirAll(filepath.Dir(e.target), 0o755); err != nil {
				return kfail("%v", err)
			}
			mode := e.mode&0o755 | 0o600 // as kubectl cp: never setuid, setgid or world-writable
			// a new file put in place, never written through a link or a
			// hard link already at that name
			if err := store.WriteFileAtomic(e.target, e.data, mode); err != nil {
				return kfail("%v", err)
			}
		}
	}
	return nil
}

// podFileMasked is a file from a pod as an AI agent may have it on this
// computer (fetchMasked's rule): a text file komando reads whole with its
// secret values [hidden]; a binary or larger one as it is, unless it holds
// a vault value. People and scripts, and --reveal, get it as it is.
func podFileMasked(cl *call, name string, b []byte) ([]byte, error) {
	if !cl.out.Mask || cl.revealOK() {
		return b, nil
	}
	if len(b) <= hiddenScanMax && bytes.IndexByte(b, 0) < 0 {
		return []byte(cl.out.Redact(string(b))), nil
	}
	if err := personalBinary(cl, b, int64(len(b))); err != nil {
		return nil, kstop(toErr(err))
	}
	sc := cl.out.NewValueScanner()
	_, _ = sc.Write(b)
	if sc.Found() {
		return nil, kstop(out.Errf(out.ExitPolicy, "SENSITIVE_FILE",
			revealHint(cl, "it is binary or larger than komando reads whole, so its secrets cannot be shown as [hidden]; if the user wants the real file on this computer, re-run with --reveal"),
			"%s holds a value from komando's vault; komando does not copy it to this computer for an AI agent", name))
	}
	return b, nil
}

// podNameOK is guardSensitiveCopy for a path in a pod, in kctl's error shape.
func podNameOK(cl *call, p string) error {
	err := guardSensitiveCopy(cl, p)
	var stop *out.Error
	if errors.As(err, &stop) {
		return kstop(stop)
	}
	return err
}

// gitPath: rel has a .git part (any case: macOS and Windows ignore it).
func gitPath(rel string) bool {
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if strings.EqualFold(part, ".git") {
			return true
		}
	}
	return false
}

// localReadOK stops kctl from reading, for an AI agent, a file of this
// computer that it would send to the cluster (-f, --from-file, cp to a
// pod), where `get` would hand it back in full. It is guardLocalRead
// (komando's own folder always; a secret file unless the person allows
// --reveal) with kctl's error shape.
func localReadOK(cl *call, p string) error {
	var stop *out.Error
	if err := guardLocalRead(cl, p); errors.As(err, &stop) {
		return kstop(stop)
	} else if err != nil {
		return err
	}
	return nil
}

// symlinkOn is the first symbolic link on the way from root down to rel
// (root itself is the user's choice), or "".
func symlinkOn(root, rel string) string {
	if rel == "." {
		return ""
	}
	p := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		p = filepath.Join(p, part)
		fi, err := os.Lstat(p)
		if err != nil {
			return "" // not there yet: nothing below it is either
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return p
		}
	}
	return ""
}

// tarRel is where a tar entry goes, relative to the destination: "" for
// base itself, the rest of the name for what lies under base. ok is false
// for a name outside base or one that climbs out (.., an absolute path).
func tarRel(name, base string) (string, bool) {
	clean := path.Clean(name)
	var rel string
	switch {
	case base == "." || base == "/": // the whole folder was copied
		rel = strings.TrimPrefix(clean, "/")
		if rel == "." {
			rel = ""
		}
	case clean == base:
		rel = ""
	case strings.HasPrefix(clean, base+"/"):
		rel = clean[len(base)+1:]
	default:
		return "", false
	}
	return rel, rel == "" || filepath.IsLocal(filepath.FromSlash(rel))
}

func tarFrom(cl *call, src, name string, w io.Writer) error {
	tw := tar.NewWriter(w)
	src = filepath.Clean(inventory.ExpandHome(src))
	err := filepath.Walk(src, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		h, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		h.Name = path.Join(name, filepath.ToSlash(rel))
		if rel == "." {
			h.Name = name
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if fi.Mode().IsRegular() {
			if err := localReadOK(cl, p); err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(tw, f)
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}
