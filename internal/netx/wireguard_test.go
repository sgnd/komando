package netx

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"

	"github.com/sgnd/komando/internal/store"
)

func keypair(t *testing.T) (priv, pub string) {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	k[0] &= 248
	k[31] = (k[31] & 127) | 64
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(p)
}

func hx(t *testing.T, b64 string) string {
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// TestWireGuardEndToEnd runs a WireGuard "server" and komando's client in
// one process over loopback UDP, then sends TCP through the tunnel. A
// preshared key (the post-quantum layer WireGuard has) comes out of the
// stored config like the private key, and reaches the tunnel: with the
// server's own key the tunnel works, with another one it does not.
func TestWireGuardEndToEnd(t *testing.T) {
	psk, other := wgPSK(t), wgPSK(t)
	for _, c := range []struct {
		name, server, client string
		works                bool
	}{
		{"no preshared key", "", "", true},
		{"preshared key", psk, psk, true},
		{"another preshared key", psk, other, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := wgEndToEnd(t, c.server, c.client)
			if c.works && err != nil {
				t.Fatal(err)
			}
			if !c.works && err == nil {
				t.Fatal("the tunnel worked with a preshared key that is not the server's")
			}
		})
	}
}

// wgPSK is a preshared key as `wg genpsk` makes one: 32 random bytes.
func wgPSK(t *testing.T) string {
	t.Helper()
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k)
}

// wgEndToEnd starts the server with serverPSK and komando's client from a
// config with clientPSK (each "": none), and echoes through the tunnel.
func wgEndToEnd(t *testing.T, serverPSK, clientPSK string) error {
	t.Helper()
	srvPriv, srvPub := keypair(t)
	cliPriv, cliPub := keypair(t)

	// server: 10.77.0.1, UDP on a free port, a TCP echo on :7
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	pc.Close()
	stun, snet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.77.0.1")}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	sdev := device.NewDevice(stun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer sdev.Close()
	uapi := fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nallowed_ip=10.77.0.2/32\n", hx(t, srvPriv), port, hx(t, cliPub))
	if serverPSK != "" {
		uapi += "preshared_key=" + hx(t, serverPSK) + "\n"
	}
	if err := sdev.IpcSet(uapi); err != nil {
		t.Fatal(err)
	}
	if err := sdev.Up(); err != nil {
		t.Fatal(err)
	}
	ln, err := snet.ListenTCP(&net.TCPAddr{Port: 7})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()

	peerPSK := ""
	if clientPSK != "" {
		peerPSK = "PresharedKey = " + clientPSK + "\n"
	}
	conf := fmt.Sprintf(`[Interface]
PrivateKey = %s
Address = 10.77.0.2/32
PostUp = this line is ignored

[Peer]
PublicKey = %s
%sEndpoint = 127.0.0.1:%d
AllowedIPs = 10.77.0.0/24
`, cliPriv, srvPub, peerPSK, port)

	clean, priv, psk, err := StripWGKeys(conf)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(clean, cliPriv) || priv != cliPriv || psk != clientPSK || clientPSK != "" && strings.Contains(clean, clientPSK) {
		t.Fatalf("keys must be taken out of the stored config")
	}
	// the VPN as `vpn wireguard add` stores it: the config without its keys,
	// and references to them (here environment variables made up for the
	// test), opened the way every command opens it
	v := &store.Vpn{Name: "office", Kind: "wireguard", Config: clean, KeyRef: "env:KOMANDO_TEST_WG_KEY"}
	t.Setenv("KOMANDO_TEST_WG_KEY", priv)
	if psk != "" {
		v.PSKRef = "env:KOMANDO_TEST_WG_PSK"
		t.Setenv("KOMANDO_TEST_WG_PSK", psk)
	}
	dial, closer, err := openWireGuard(context.Background(), v)
	if err != nil {
		t.Fatal(err)
	}
	defer closer.Close()

	wait := 10 * time.Second
	if serverPSK != clientPSK {
		wait = 3 * time.Second // the handshake never completes: no need to wait long
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	nc, err := dial(ctx, "tcp", "10.77.0.1:7")
	if err != nil {
		return fmt.Errorf("dial through WireGuard: %w", err)
	}
	defer nc.Close()
	if _, err := nc.Write([]byte("ping")); err != nil {
		return err
	}
	buf := make([]byte, 4)
	_ = nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(nc, buf); err != nil || string(buf) != "ping" {
		return fmt.Errorf("echo through WireGuard: %q %v", buf, err)
	}
	return nil
}

func TestParseWGErrors(t *testing.T) {
	for _, bad := range []string{
		"[Interface]\nPrivateKey = x\n",        // no address
		"[Interface]\nAddress = 10.0.0.2/32\n", // no peer
		"[Interface]\nAddress = nope\n[Peer]\nPublicKey = x\nAllowedIPs = 0.0.0.0/0\n",
		"[Interface]\nAddress = 10.0.0.2\n[Peer]\nAllowedIPs = 0.0.0.0/0\n", // no PublicKey
	} {
		if _, err := ParseWG(bad); err == nil {
			t.Errorf("expected an error for %q", bad)
		}
	}
}
