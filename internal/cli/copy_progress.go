package cli

import (
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"

	"github.com/sgnd/komando/internal/sshx"
)

// --progress: with -o json, upload, download, cp, sync and storage
// upload/download write how far they are to stderr, one JSON object per
// line (NDJSON), at most about 4 a second, then one "done" line. The
// stdout envelope stays as it is. A program (the Mac app, an agent) draws
// a progress bar from it; it holds paths and counts, never file contents.
// A copy with servers names the server on each progress line, and says once
// per server how it ended, before the done line.
//
//	{"event":"progress","file":"db.sql.gz","bytes_done":1048576,"bytes_total":4194304,"files_done":0,"files_total":1}
//	{"event":"progress","host":"web1","file":"app.conf","bytes_done":10,"bytes_total":20,"files_done":0,"files_total":2}
//	{"event":"host_done","host":"web1","ok":false,"error":{"code":"CONNECT_TIMEOUT","message":"..."}}
//	{"event":"done","file":"db.sql.gz","bytes_done":4194304,"bytes_total":4194304,"files_done":1,"files_total":1,"ok":true}

const progressUsage = "with -o json, write progress to the error output (stderr), one JSON object per line"

// progressEvery is the shortest time between two progress lines.
const progressEvery = 250 * time.Millisecond

// progressClock is the clock progress lines are timed by (a variable so
// tests can move it).
var progressClock = time.Now

// progressEvent is one NDJSON line. A total is null while it is not
// known (a folder download from a server lists nothing first).
type progressEvent struct {
	Event      string `json:"event"`          // progress, done
	Host       string `json:"host,omitempty"` // progress only: the server the file goes to or comes from
	File       string `json:"file"`           // the file being moved; inside a folder, its path in the folder
	BytesDone  int64  `json:"bytes_done"`
	BytesTotal *int64 `json:"bytes_total"`
	FilesDone  int    `json:"files_done"`
	FilesTotal *int   `json:"files_total"`
	OK         *bool  `json:"ok,omitempty"` // done only: whether the command ended without an error
}

// progressHostEvent is the line that says how one server ended.
type progressHostEvent struct {
	Event string         `json:"event"` // host_done
	Host  string         `json:"host"`
	OK    bool           `json:"ok"`
	Error *progressError `json:"error,omitempty"`
}

type progressError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// xferProgress counts one command's transfer: every server and file in it.
type xferProgress struct {
	cl       *call // the call it works for
	mu       sync.Mutex
	w        io.Writer
	last     time.Time
	sent     bool
	file     string
	bytes    int64
	files    int
	totBytes int64
	totFiles int
	parts    int  // how many totals make the whole one known
	got      int  // totals given so far
	noTotal  bool // a part cannot know its total
	finished bool
	ended    map[string]bool // the servers whose host_done line is out
}

// progressPart is the share of one server (or of the whole command when
// it has one side): it gives its total once. A nil part does nothing, so
// code without --progress calls it freely.
type progressPart struct {
	p    *xferProgress
	host string // the server, "" for storage and for the whole command
	file string // the file this part moves now
	once sync.Once
}

type progressKey struct{}

// progressFrom is the part ctx carries, or nil.
func progressFrom(ctx context.Context) *progressPart {
	pp, _ := ctx.Value(progressKey{}).(*progressPart)
	return pp
}

// startProgress turns --progress on for one command run: with -o json and
// a real run, the returned ctx carries it and finish writes the done line.
// Otherwise ctx is returned as it is and nothing is written.
func startProgress(cl *call, ctx context.Context, on bool) (context.Context, func(error) error) {
	if !on || cl.out.Format == "text" || cl.dryRun() {
		return ctx, func(err error) error { return err }
	}
	ctx, p := withProgress(cl, ctx, cl.out.Err)
	return ctx, func(err error) error {
		p.done(err == nil)
		return err
	}
}

// withProgress is ctx carrying a new progress count, written to w.
func withProgress(cl *call, ctx context.Context, w io.Writer) (context.Context, *xferProgress) {
	p := &xferProgress{cl: cl, w: w, parts: 1}
	return context.WithValue(ctx, progressKey{}, &progressPart{p: p}), p
}

// eachServer says the totals come from n servers, one part each
// (progressServer); before, the command was one part.
func (pp *progressPart) eachServer(n int) {
	if pp == nil {
		return
	}
	pp.p.mu.Lock()
	pp.p.parts = n
	pp.p.mu.Unlock()
}

// progressServer gives one server's work its own part. settle counts a
// server that ended before it knew its total (it could not connect) as
// moving nothing, so the others' totals still show. counted says the
// command gave this server's total already.
func progressServer(ctx context.Context, host string, counted bool) (context.Context, func()) {
	pp := progressFrom(ctx)
	if pp == nil {
		return ctx, func() {}
	}
	own := &progressPart{p: pp.p, host: host}
	if counted {
		own.once.Do(func() {})
	}
	return context.WithValue(ctx, progressKey{}, own), func() { own.total(0, 0) }
}

// hostWork is fn, the work for one server of a copy, with its own part and
// its host_done line.
func hostWork(counted bool, fn func(context.Context, *sshx.Client) (any, error)) func(context.Context, *sshx.Client) (any, error) {
	return func(ctx context.Context, c *sshx.Client) (any, error) {
		ctx, settle := progressServer(ctx, hostName(c), counted)
		v, err := fn(ctx, c)
		settle()
		progressFrom(ctx).hostDone(hostName(c), copyFailed(v, err))
		return v, err
	}
}

// hostsDone writes the host_done line of each server that has none yet: one
// komando could not connect to never came to hostWork.
func (pp *progressPart) hostsDone(res []outcome) {
	for _, r := range res {
		pp.hostDone(r.Host.Name, copyFailed(r.Value, r.Err))
	}
}

// hostDone says once how a server ended; err is nil when it worked.
func (pp *progressPart) hostDone(host string, err error) {
	if pp == nil || host == "" {
		return
	}
	p := pp.p
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.finished || p.ended[host] {
		return
	}
	if p.ended == nil {
		p.ended = map[string]bool{}
	}
	p.ended[host] = true
	ev := progressHostEvent{Event: "host_done", Host: host, OK: err == nil}
	if err != nil {
		e := toErr(err)
		ev.Error = &progressError{Code: e.Code, Message: p.cl.out.Redact(e.Message)}
	}
	p.line(ev)
}

// total is this part's files and bytes; only the first call counts.
func (pp *progressPart) total(files int, bytes int64) {
	if pp == nil {
		return
	}
	pp.once.Do(func() {
		p := pp.p
		p.mu.Lock()
		p.got++
		p.totFiles += files
		p.totBytes += bytes
		p.mu.Unlock()
	})
}

// unknown says this part cannot know its total: the totals stay null.
func (pp *progressPart) unknown() {
	if pp == nil {
		return
	}
	pp.once.Do(func() {
		p := pp.p
		p.mu.Lock()
		p.got++
		p.noTotal = true
		p.mu.Unlock()
	})
}

// start names the file being moved now.
func (pp *progressPart) start(file string) {
	if pp == nil {
		return
	}
	p := pp.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.file, pp.file = file, file
	p.tick(pp)
}

// skip counts n bytes as done without moving them: the part of a file
// that --continue found at the destination already.
func (pp *progressPart) skip(n int64) {
	if pp == nil {
		return
	}
	pp.add(n)
}

// fileDone counts one file moved in full.
func (pp *progressPart) fileDone() {
	if pp == nil {
		return
	}
	p := pp.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.files++
	p.tick(pp)
}

func (pp *progressPart) add(n int64) {
	if n == 0 {
		return
	}
	p := pp.p
	p.mu.Lock()
	defer p.mu.Unlock()
	p.bytes += n
	p.tick(pp)
}

// reader counts what is read from r. A reader that can seek still can
// (an FTP upload starts over after a reconnect): the count follows it.
func (pp *progressPart) reader(r io.Reader) io.Reader {
	if pp == nil {
		return r
	}
	c := &countReader{r: r, pp: pp}
	if s, ok := r.(io.Seeker); ok {
		return &countReadSeeker{countReader: c, s: s}
	}
	return c
}

// writer counts what is written to it (to go beside the real writer).
func (pp *progressPart) writer() io.Writer {
	if pp == nil {
		return nil
	}
	return &countReader{pp: pp}
}

type countReader struct {
	r   io.Reader
	pp  *progressPart
	pos int64
}

func (c *countReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.pos += int64(n)
	c.pp.add(int64(n))
	return n, err
}

func (c *countReader) Write(b []byte) (int, error) {
	c.pp.add(int64(len(b)))
	return len(b), nil
}

type countReadSeeker struct {
	*countReader
	s io.Seeker
}

func (c *countReadSeeker) Seek(off int64, whence int) (int64, error) {
	n, err := c.s.Seek(off, whence)
	if err == nil {
		c.pp.add(n - c.pos)
		c.pos = n
	}
	return n, err
}

// tick writes a progress line unless one went out less than progressEvery
// ago. The caller holds mu.
func (p *xferProgress) tick(pp *progressPart) {
	if p.sent && progressClock().Sub(p.last) < progressEvery {
		return
	}
	p.write(progressEvent{Event: "progress", Host: pp.host, File: pp.file})
	p.sent, p.last = true, progressClock()
}

// done writes the last line, once, whatever the throttle says.
func (p *xferProgress) done(ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.finished {
		return
	}
	p.finished = true
	p.write(progressEvent{Event: "done", File: p.file, OK: &ok})
}

// write adds the counts to e and writes it.
func (p *xferProgress) write(e progressEvent) {
	if p.finished && e.Event != "done" {
		return
	}
	e.BytesDone, e.FilesDone = p.bytes, p.files
	e.File = p.cl.out.Redact(e.File) // a name never shows a secret value
	if !p.noTotal && p.got >= p.parts {
		b, f := p.totBytes, p.totFiles
		e.BytesTotal, e.FilesTotal = &b, &f
	}
	p.line(e)
}

// line writes one JSON line. The caller holds mu.
func (p *xferProgress) line(e any) {
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	_, _ = p.w.Write(append(b, '\n'))
}
