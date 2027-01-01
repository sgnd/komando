package netx

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"github.com/sgnd/komando/internal/flock"
	"github.com/sgnd/komando/internal/out"
	"github.com/sgnd/komando/internal/store"
)

// A WireGuard interface key may run in one session at a time on this
// computer: two sessions with the same key take turns being the peer the
// server answers, and both break. The key lock is per user and outside any
// komando home, so it also sees sessions of other homes.

// KeyHolder is the komando process that runs a WireGuard session for one
// interface key, as the key lock records it. It never holds the private key.
type KeyHolder struct {
	PublicKey string `json:"public_key"`
	PID       int    `json:"pid"`
	ProcStart string `json:"proc_start,omitempty"` // ProcessStart of PID: a reused pid is another process
	Socks     string `json:"socks,omitempty"`
	Home      string `json:"home"`
	Vpn       string `json:"vpn"`
	// Users are the VPN entries of Home that use this session (the same
	// key); the last one's `vpn down` stops it.
	Users []string `json:"users,omitempty"`
	// Command is true for a plain command that opened the tunnel itself
	// (no `vpn wireguard start` session); it gives the key back when it ends.
	Command bool `json:"command,omitempty"`
}

// KeyLockDir is the per-user folder of key locks; tests point it elsewhere.
var KeyLockDir = func() (string, error) {
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "komando", "wireguard"), nil
}

// WGPublicKey derives the base64 public key of a base64 private key.
func WGPublicKey(private string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(private))
	if err != nil || len(b) != 32 {
		return "", errors.New("the WireGuard private key is not a key (32 bytes in base64)")
	}
	pub, err := curve25519.X25519(b, curve25519.Basepoint)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// Alive reports whether the recorded process still runs: the same pid with
// the same start time.
func (h *KeyHolder) Alive() bool {
	if h == nil || !Alive(h.PID) {
		return false
	}
	if !startTimesKnown {
		return true
	}
	return h.ProcStart != "" && ProcessStart(h.PID) == h.ProcStart
}

// withKeyRecord runs fn with the record for pub (nil when there is none or
// it does not parse), holding the record's file lock.
func withKeyRecord(pub string, fn func(path string, cur *KeyHolder) error) error {
	dir, err := KeyLockDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := privateDir(dir); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(pub))
	path := filepath.Join(dir, hex.EncodeToString(sum[:12])+".json")
	lf, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	if err := flock.Lock(lf); err != nil {
		return err
	}
	defer func() { _ = flock.Unlock(lf) }()
	var cur *KeyHolder
	if b, err := os.ReadFile(path); err == nil {
		var h KeyHolder
		if json.Unmarshal(b, &h) == nil && h.PublicKey == pub {
			cur = &h
		}
	}
	return fn(path, cur)
}

// KeyInUse is the live process holding pub, or nil.
func KeyInUse(pub string) (*KeyHolder, error) {
	var live *KeyHolder
	err := withKeyRecord(pub, func(_ string, cur *KeyHolder) error {
		if cur.Alive() {
			live = cur
		}
		return nil
	})
	return live, err
}

// ClaimKey records h as the holder of h.PublicKey. When another live
// process holds it, nothing is written and that holder is returned. A
// record whose process has ended is taken over.
func ClaimKey(h KeyHolder) (other *KeyHolder, err error) {
	err = withKeyRecord(h.PublicKey, func(path string, cur *KeyHolder) error {
		if cur.Alive() && cur.PID != h.PID {
			other = cur
			return nil
		}
		if cur != nil && cur.PID == h.PID && len(h.Users) == 0 {
			h.Users = cur.Users
		}
		if len(h.Users) == 0 {
			h.Users = []string{h.Vpn}
		}
		return writeKeyRecord(path, h)
	})
	return other, err
}

func writeKeyRecord(path string, h KeyHolder) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// EditKeyUsers changes the Users of the key record the process pid
// (started at procStart) holds; nothing when it holds none.
func EditKeyUsers(pid int, procStart string, fn func(users []string) []string) error {
	dir, err := KeyLockDir()
	if err != nil {
		return err
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		var h KeyHolder
		if b, err := os.ReadFile(f); err != nil || json.Unmarshal(b, &h) != nil || h.PID != pid || h.ProcStart != procStart {
			continue
		}
		return withKeyRecord(h.PublicKey, func(path string, cur *KeyHolder) error {
			if cur == nil || cur.PID != pid || cur.ProcStart != procStart {
				return nil
			}
			cur.Users = fn(cur.Users)
			return writeKeyRecord(path, *cur)
		})
	}
	return nil
}

// ReleaseKey removes the record of pub while it is still pid's.
func ReleaseKey(pub string, pid int) error {
	return withKeyRecord(pub, func(path string, cur *KeyHolder) error {
		if cur == nil || cur.PID != pid {
			return nil
		}
		return os.Remove(path)
	})
}

// KeyInUseErr is the error (VPN_KEY_IN_USE) for v when holder h, another
// live process, runs v's WireGuard key.
func KeyInUseErr(v *store.Vpn, h *KeyHolder) error {
	if h.Command {
		// the session to start is this home's own VPN v, so no KOMANDO_HOME
		return out.Errf(out.ExitConflict, "VPN_KEY_IN_USE",
			"one WireGuard key runs in one tunnel at a time: run it again when the other command ends, or start one session that every command shares with `komando vpn wireguard start "+v.Name+"`",
			"VPN %s: its WireGuard key is in use by another komando command, process %d (VPN %s, komando home %s)", v.Name, h.PID, h.Vpn, h.Home)
	}
	env := ""
	if filepath.Clean(h.Home) != filepath.Clean(store.Home()) {
		env = "KOMANDO_HOME=" + h.Home + " "
	}
	return out.Errf(out.ExitConflict, "VPN_KEY_IN_USE",
		"one WireGuard key runs in one session at a time: stop the other with `"+env+"komando vpn wireguard stop "+h.Vpn+"`, or give this VPN a key of its own with `komando vpn wireguard add "+v.Name+" --config FILE`",
		"VPN %s: its WireGuard key is in use by komando process %d (VPN %s, komando home %s)", v.Name, h.PID, h.Vpn, h.Home)
}

// CommandKeyWait bounds how long a plain command waits for another plain
// command that holds the same WireGuard key; tests shorten it.
var CommandKeyWait = 30 * time.Second

// claimCommandKey claims pub for a plain command that opens v's tunnel
// itself. Two tunnels with one key break each other (the server answers
// one of them), so a second command waits up to CommandKeyWait for another
// command to end, and is VPN_KEY_IN_USE for a session or when the wait
// runs out. When this process already holds the key (`vpn serve`) nothing
// is claimed. release gives the claim back. A cancel during the wait
// returns ctx's error.
//
// One process that opens two tunnels on the same key (two targets of one
// command) claims it once: the second open sees its own claim and claims
// nothing, so closing the first tunnel gives the key back while the second
// still runs. Two tunnels with one key break each other anyway; this lock
// is only between processes.
func claimCommandKey(ctx context.Context, v *store.Vpn, pub string) (release func(), err error) {
	pid := os.Getpid()
	me := KeyHolder{PublicKey: pub, PID: pid, ProcStart: ProcessStart(pid), Home: store.Home(), Vpn: v.Name, Command: true}
	deadline := time.Now().Add(CommandKeyWait)
	for {
		var other *KeyHolder
		own := false
		err := withKeyRecord(pub, func(path string, cur *KeyHolder) error {
			if cur.Alive() {
				if cur.PID == pid {
					own = true
				} else {
					other = cur
				}
				return nil
			}
			return writeKeyRecord(path, me)
		})
		switch {
		case err != nil:
			return nil, err
		case own:
			return func() {}, nil
		case other == nil:
			return func() { _ = ReleaseKey(pub, pid) }, nil
		case !other.Command || !time.Now().Before(deadline):
			return nil, KeyInUseErr(v, other)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}
