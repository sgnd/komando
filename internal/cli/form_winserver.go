package cli

import (
	"net/url"
	"strconv"

	"github.com/sgnd/komando/internal/sshx"
	"github.com/sgnd/komando/internal/store"
)

// The Windows questions of the server forms. `host ssh add` asks what the
// server runs, since Windows runs commands in PowerShell (a Windows server
// is reached over OpenSSH there, as since Windows Server 2019). `host winrm
// add` has no such question: WinRM is Windows, and the form goes straight to
// its own questions (the address, the user, how it encrypts, the port; the
// password the command asks hidden).

// serverOSQ asks what the server runs: Linux, or Windows over OpenSSH.
func serverOSQ() formQ {
	return formQ{key: "os", label: "System", ask: "What does the server run?",
		help: "komando runs commands in PowerShell on Windows and in a shell on everything else.",
		def:  func(*store.State, formAnswers) string { return "linux" },
		choices: func(*store.State, formAnswers) []pickRow {
			return []pickRow{{label: "Linux", detail: "or another Unix, like FreeBSD", value: "linux"},
				{label: "Windows", detail: "Windows Server, over OpenSSH (commands run in PowerShell)", value: "windows"}}
		}}
}

// serverWinRMPasswordQ asks where the password comes from: typed next,
// hidden, or one saved before for this user (formSavedRows). It is always
// asked, as the ssh form always asks how it logs in: WinRM always logs in
// with a password.
func serverWinRMPasswordQ() formQ {
	return formQ{key: "password", label: "Password", ask: "Where does the password come from?",
		help: "Type it when the command asks, or pick one you saved with komando credential password add.",
		def:  func(*store.State, formAnswers) string { return "yes" },
		choices: func(st *store.State, a formAnswers) []pickRow {
			return append([]pickRow{{label: "I type it next", detail: "hidden; komando keeps it as a saved password", value: "yes"}},
				formSavedRows(st, a["user"])...)
		}}
}

// serverWinRMTLSQ asks how WinRM encrypts: HTTPS with the certificate
// checked is the default; the other two say what they give up.
func serverWinRMTLSQ() formQ {
	return formQ{key: "winrmtls", label: "Encryption", ask: "How does WinRM encrypt the connection?",
		help: "Pick the first unless komando test says the certificate is not trusted. A certificate from your company's CA: keep the first and see " + releaseSite + "/blob/main/docs/features/windows.md.",
		def:  func(*store.State, formAnswers) string { return "" },
		choices: func(*store.State, formAnswers) []pickRow {
			return []pickRow{{label: "HTTPS, checked", detail: "port 5986; winrm quickconfig -transport:https turns it on", value: ""},
				{label: "HTTPS, certificate not checked", detail: "for a certificate the server made itself", value: "skip-verify"},
				{label: "HTTP, unencrypted", detail: "port 5985; commands and output can be read on the way", value: "off"}}
		}}
}

// serverWinRMPortQ asks the WinRM port: 5986 for HTTPS, 5985 for HTTP,
// or the one typed after the address.
func serverWinRMPortQ() formQ {
	return formQ{key: "winrmport", label: "Port", ask: "Which WinRM port does it use?",
		help: "Almost always 5986 for HTTPS and 5985 for HTTP.", check: formPortProblem,
		def: func(_ *store.State, a formAnswers) string {
			if h, err := sshx.ParseAdhoc(a["address"]); err == nil && h.Port != 0 {
				return strconv.Itoa(h.Port)
			}
			return serverWinRMUsualPort(a)
		}}
}

func serverWinRMUsualPort(a formAnswers) string {
	if a["winrmtls"] == "off" {
		return "5985"
	}
	return "5986"
}

// serverWinRMBuild is host winrm add NAME winrm://USER@HOST: WinRM always logs
// in with a password, which the command asks for hidden.
func serverWinRMBuild(_ *store.State, a formAnswers) [][]string {
	addr := a["address"]
	if h, err := sshx.ParseAdhoc(addr); err == nil {
		addr = h.Address
	}
	w := "winrm://" + a["user"] + "@" + formHostPort(addr, a["winrmport"], serverWinRMUsualPort(a))
	if a["winrmtls"] != "" {
		w += "?" + url.Values{"tls": {a["winrmtls"]}}.Encode()
	}
	args := []string{"host", "winrm", "add", a["name"], w, "--ask-password"}
	if n := formSavedName(a["password"]); n != "" {
		args = append(args[:len(args)-1], formCredentialFlag(n)...)
	}
	return [][]string{formFlags(args, a), {"test", a["name"]}}
}
