package cli

import (
	"context"
	"encoding/base64"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/sshx"
)

// fs, upload and download on Windows servers. There is no SFTP over WinRM,
// so both ways to Windows use PowerShell: file contents travel as base64
// lines on the command's input and output. Paths are Windows paths
// (C:\inetpub\app.config, or C:/inetpub/app.config); "" and ~ are the
// login user's profile folder.

// winPath is the start of every file script: $p is the path, made
// absolute against the login's profile folder, and mark writes a marker.
func winPath(p string) string {
	return `$ErrorActionPreference = 'Stop'
function mark($m) { [Console]::Out.WriteLine('#komando:' + $m) }
$p = ` + sshx.PSQ(p) + `
if ($p -eq '' -or $p -eq '~') { $p = $HOME } elseif ($p -like '~[\/]*') { $p = Join-Path $HOME $p.Substring(2) }
$p = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($p)
`
}

// winCatch wraps body so a missing path or a refused one becomes a marker.
func winCatch(body string) string {
	return "try {\n" + body + `
} catch [System.UnauthorizedAccessException] { mark 'denied'; exit 0
} catch [System.Management.Automation.ItemNotFoundException] { mark 'not-found'; exit 0
} catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] { mark 'not-found'; exit 0 }
`
}

// winMarkerErr is the error a file script's marker stands for, or nil.
func winMarkerErr(p string, m map[string]string) error {
	switch {
	case hasKey(m, "not-found"):
		return fsErrHint(p, os.ErrNotExist, "")
	case hasKey(m, "denied"):
		return out.Errf(out.ExitRemote, "PERMISSION_DENIED", "log in as a user with the rights to it (Windows has no sudo)", "%s: access denied", p)
	case hasKey(m, "dir"):
		return isADirectory(p)
	case hasKey(m, "no-dir"):
		return folderMissing(m["no-dir"])
	}
	return nil
}

func hasKey(m map[string]string, k string) bool { _, ok := m[k]; return ok }

// winWriteOpts are the upload options Windows has.
type winWriteOpts struct {
	mkdirs  bool
	intoDir string // a folder at the path gets the file under this name
}

// winWriteScript writes the base64 lines on its input to a temporary file
// next to p, then puts it in place in one step: [IO.File]::Replace keeps the old file's permissions (ACL).
func winWriteScript(p string, o winWriteOpts) string {
	var b strings.Builder
	b.WriteString(winPath(p))
	if o.intoDir != "" {
		b.WriteString("if ([IO.Directory]::Exists($p)) { $p = Join-Path $p " + sshx.PSQ(o.intoDir) + " }\n")
	}
	b.WriteString(`$dir = [IO.Path]::GetDirectoryName($p)
if ([IO.Directory]::Exists($p)) { mark 'dir'; exit 0 }
if (-not [IO.Directory]::Exists($dir)) { if ($` + strconv.FormatBool(o.mkdirs) + `) { [void][IO.Directory]::CreateDirectory($dir) } else { mark ('no-dir=' + $dir); exit 0 } }
$exists = [IO.File]::Exists($p)
`)
	body := `$tmp = Join-Path $dir ('.komando-' + [guid]::NewGuid().ToString('N') + '.tmp')
$sha = [Security.Cryptography.SHA256]::Create()
$n = 0
try {
  $out = [IO.File]::Open($tmp, 'CreateNew', 'Write', 'None')
  try {
    while ($null -ne ($l = [Console]::In.ReadLine())) {
      if ($l.Length -eq 0) { continue }
      $d = [Convert]::FromBase64String($l)
      $out.Write($d, 0, $d.Length); [void]$sha.TransformBlock($d, 0, $d.Length, $null, 0); $n += $d.Length
    }
  } finally { $out.Close() }
  [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
`
	body += `  if ($exists) { [IO.File]::Replace($tmp, $p, [NullString]::Value) } else { [IO.File]::Move($tmp, $p) }
} catch { if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }; throw }
mark ('path=' + $p)
mark ('bytes=' + $n)
mark ('replaced=' + $exists)
mark ('sha256=' + ([BitConverter]::ToString($sha.Hash) -replace '-', '').ToLower())`
	b.WriteString(winCatch(body))
	return b.String()
}

// winWrite writes src to p on a Windows server (upload).
func winWrite(ctx context.Context, c *sshx.Client, p string, src io.Reader, o winWriteOpts) (map[string]string, error) {
	var stdout strings.Builder
	code, stderr, err := sshx.RunPS(ctx, c, winWriteScript(p, o), &b64Lines{r: src}, &stdout)
	if err != nil {
		return nil, err
	}
	m := winMarkers(stdout.String())
	if e := winMarkerErr(p, m); e != nil {
		return m, e
	}
	if code != 0 || m["sha256"] == "" {
		return m, out.Errf(out.ExitRemote, "REMOTE_WRITE_FAILED", "check that the user may write to the folder and the disk has free space: `komando host ssh exec TARGET --read-only -- Get-PSDrive`", "cannot write %s: %s; the file was not changed", p, dash(strings.TrimSpace(stderr)))
	}
	return m, nil
}

// b64Lines reads r as base64 lines (48 KiB of data each).
type b64Lines struct {
	r   io.Reader
	buf []byte
	eof bool
}

func (l *b64Lines) Read(p []byte) (int, error) {
	for len(l.buf) == 0 {
		if l.eof {
			return 0, io.EOF
		}
		chunk := make([]byte, 48<<10)
		n, err := io.ReadFull(l.r, chunk)
		if n > 0 {
			l.buf = append([]byte(base64.StdEncoding.EncodeToString(chunk[:n])), '\n')
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			l.eof = true
		} else if err != nil {
			return 0, err
		}
	}
	n := copy(p, l.buf)
	l.buf = l.buf[n:]
	return n, nil
}

// winBase is the last part of a Windows or Unix path.
func winBase(p string) string {
	p = strings.TrimRight(p, `\/`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}
