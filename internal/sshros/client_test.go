package sshros

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/profemzy/routerctl/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestValidateMenuAllowlist(t *testing.T) {
	for _, m := range AllMenus {
		if err := ValidateMenu(m); err != nil {
			t.Fatalf("expected menu %q to be allowed, got %v", m, err)
		}
		cmd, err := BuildReadCommand(m, "BEGIN", "END")
		if err != nil {
			t.Fatalf("BuildReadCommand(%q) failed: %v", m, err)
		}
		if !strings.Contains(cmd, "options=json.no-string-conversion") {
			t.Fatalf("command missing options=json.no-string-conversion: %s", cmd)
		}
	}

	forbidden := []Menu{
		Menu("/log"),
		Menu("/ip/firewall/connection"),
		Menu("/system/script"),
		Menu("/system/backup"),
		Menu("/ip/dns; /system/reboot"),
		Menu(""),
	}
	for _, m := range forbidden {
		if err := ValidateMenu(m); err == nil {
			t.Fatalf("expected forbidden menu %q to be rejected", m)
		}
		if _, err := BuildReadCommand(m, "BEGIN", "END"); err == nil {
			t.Fatalf("expected BuildReadCommand to reject %q", m)
		}
	}
}

func TestExtractFramedJSON(t *testing.T) {
	begin, end, err := newSentinelPair()
	if err != nil {
		t.Fatalf("newSentinelPair: %v", err)
	}
	if begin == end || !strings.HasPrefix(begin, "__ROUTERCTL_BEGIN_") || !strings.HasPrefix(end, "__ROUTERCTL_END_") {
		t.Fatalf("unexpected sentinel pair: %q %q", begin, end)
	}

	payloadJSON := `[{"comment":"__ROUTERCTL_END__ \"quoted\" \\\\ path","name":"00123","code":"1234"}]`
	raw := []byte(begin + "\r\n" + payloadJSON + "\r\n" + end + "\r\n")
	got, err := ExtractFramedJSON(raw, begin, end)
	if err != nil {
		t.Fatalf("ExtractFramedJSON valid payload failed: %v", err)
	}
	var decoded []map[string]string
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatalf("unmarshal decoded payload: %v", err)
	}
	if decoded[0]["name"] != "00123" || decoded[0]["code"] != "1234" {
		t.Fatalf("numeric-looking strings lost fidelity: %+v", decoded[0])
	}
	if !strings.Contains(decoded[0]["comment"], "__ROUTERCTL_END__") {
		t.Fatalf("sentinel-like comment corrupted: %q", decoded[0]["comment"])
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"missing begin", payloadJSON + "\n" + end + "\n"},
		{"missing end (truncated)", begin + "\n" + payloadJSON + "\n"},
		{"text before begin (RouterOS error)", "syntax error (line 1 column 5)\n" + begin + "\n" + payloadJSON + "\n" + end + "\n"},
		{"text after end", begin + "\n" + payloadJSON + "\n" + end + "\nfailure: timeout\n"},
		{"duplicate end", begin + "\n" + payloadJSON + "\n" + end + "\n" + end + "\n"},
		{"empty body", begin + "\n\n" + end + "\n"},
		{"invalid JSON", begin + "\n{not valid json\n" + end + "\n"},
		{"reversed sentinels", end + "\n[]\n" + begin + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ExtractFramedJSON([]byte(tc.raw), begin, end); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestReadJSONRejectsDisallowedMenuWithoutConnection(t *testing.T) {
	c := &Client{maxBytes: DefaultMaxResponseBytes}
	if _, err := c.ReadJSON(context.Background(), Menu("/log")); err == nil {
		t.Fatal("expected /log to be rejected before connection check")
	}
}

func TestClientReadJSONEndToEndCapAndStderr(t *testing.T) {
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	_, clientPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen client key: %v", err)
	}
	clientSigner, err := ssh.NewSignerFromKey(clientPriv)
	if err != nil {
		t.Fatalf("client signer: %v", err)
	}
	clientPub := clientSigner.PublicKey()

	tmpDir := t.TempDir()
	keyBlock, err := ssh.MarshalPrivateKey(clientPriv, "")
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	keyPath := filepath.Join(tmpDir, "id_ed25519")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(keyBlock), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	fmt.Sscanf(portStr, "%d", &port)

	knownHostsPath := filepath.Join(tmpDir, "known_hosts")
	khLine := fmt.Sprintf("[%s]:%d %s", host, port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))))
	if err := os.WriteFile(knownHostsPath, []byte(khLine+"\n"), 0o600); err != nil {
		t.Fatalf("write known_hosts: %v", err)
	}

	serverCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(clientPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unauthorized key")
		},
	}
	serverCfg.AddHostKey(hostSigner)

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sConn, chans, reqs, err := ssh.NewServerConn(conn, serverCfg)
		if err != nil {
			return
		}
		defer sConn.Close()
		go ssh.DiscardRequests(reqs)
		for newCh := range chans {
			if newCh.ChannelType() != "session" {
				_ = newCh.Reject(ssh.UnknownChannelType, "unknown")
				continue
			}
			ch, chReqs, err := newCh.Accept()
			if err != nil {
				continue
			}
			go func(ch ssh.Channel, reqs <-chan *ssh.Request) {
				defer ch.Close()
				for req := range reqs {
					if req.Type != "exec" {
						_ = req.Reply(false, nil)
						continue
					}
					var payload struct{ Cmd string }
					_ = ssh.Unmarshal(req.Payload, &payload)
					_ = req.Reply(true, nil)

					parts := strings.Split(payload.Cmd, `"`)
					begin, end := parts[1], parts[3]

					switch {
					case strings.Contains(payload.Cmd, string(MenuIdentity)):
						_, _ = ch.Stderr().Write([]byte("harmless banner warning\n"))
						_, _ = fmt.Fprintf(ch, "%s\r\n{\"name\":\"loopback-router\"}\r\n%s\r\n", begin, end)
					case strings.Contains(payload.Cmd, string(MenuFirewallFilter)):
						chunk := strings.Repeat("x", 64*1024)
						_, _ = fmt.Fprintf(ch, "%s\r\n[{\"comment\":\"", begin)
						for i := 0; i < 64; i++ {
							if _, wErr := ch.Write([]byte(chunk)); wErr != nil {
								return
							}
						}
						_, _ = fmt.Fprintf(ch, "\"}]\r\n%s\r\n", end)
					}
					_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{Status: 0}))
					return
				}
			}(ch, chReqs)
		}
	}()

	var warned bool
	cfg := config.ConnectionConfig{
		Host:           host,
		Port:           port,
		User:           "admin",
		KeyFile:        keyPath,
		KnownHosts:     knownHostsPath,
		DialTimeout:    5 * time.Second,
		CommandTimeout: 5 * time.Second,
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	client, err := Dial(context.Background(), cfg, WithMaxBytes(4096), WithWarnLogger(func(string, ...any) {
		warned = true
	}))
	if err != nil {
		t.Fatalf("Dial loopback SSH: %v", err)
	}
	defer client.Close()

	raw, err := client.ReadJSON(context.Background(), MenuIdentity)
	if err != nil {
		t.Fatalf("ReadJSON MenuIdentity failed: %v", err)
	}
	if string(raw) != `{"name":"loopback-router"}` {
		t.Fatalf("unexpected payload: %s", string(raw))
	}
	if !warned {
		t.Fatal("expected harmless stderr to trigger warn logger")
	}

	start := time.Now()
	_, err = client.ReadJSON(context.Background(), MenuFirewallFilter)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "maximum size cap") {
		t.Fatalf("expected maximum size cap error, got %v (elapsed=%v)", err, elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("overflow detection took too long (%v); likely blocked on SSH channel window", elapsed)
	}
}

func TestDialTransportErrorHints(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("SSH_AUTH_SOCK", "")

	// Missing known_hosts suggests --known-hosts and seeding with ssh admin@<host>.
	_, err := Dial(context.Background(), config.ConnectionConfig{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		KeyFile:        filepath.Join(tmp, "missing_key"),
		KnownHosts:     filepath.Join(tmp, "missing_known_hosts"),
		DialTimeout:    time.Second,
		CommandTimeout: time.Second,
	})
	if err == nil {
		t.Fatal("expected missing known_hosts error")
	}
	for _, want := range []string{"--known-hosts", "ssh admin@192.0.2.1"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("known_hosts error %q missing hint %q", err.Error(), want)
		}
	}

	// Existing empty known_hosts + missing key suggests --key-file / ssh-agent.
	khPath := filepath.Join(tmp, "known_hosts")
	if err := os.WriteFile(khPath, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Dial(context.Background(), config.ConnectionConfig{
		Host:           "192.0.2.1",
		Port:           2222,
		User:           "ops",
		KeyFile:        filepath.Join(tmp, "missing_key"),
		KnownHosts:     khPath,
		DialTimeout:    time.Second,
		CommandTimeout: time.Second,
	})
	if err == nil {
		t.Fatal("expected missing SSH key error")
	}
	for _, want := range []string{"--key-file", "ssh-agent"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("missing key error %q missing hint %q", err.Error(), want)
		}
	}

	// Unparseable / passphrase-protected key suggests --key-file / ssh-agent.
	badKey := filepath.Join(tmp, "bad_key")
	if err := os.WriteFile(badKey, []byte("not-a-valid-private-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Dial(context.Background(), config.ConnectionConfig{
		Host:           "192.0.2.1",
		Port:           22,
		User:           "admin",
		KeyFile:        badKey,
		KnownHosts:     khPath,
		DialTimeout:    time.Second,
		CommandTimeout: time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "ssh-agent") {
		t.Fatalf("expected parse key hint with ssh-agent, got %v", err)
	}

	// annotateHandshakeError covers unknown host key, mismatched host key, and auth failure.
	cfg := config.ConnectionConfig{
		Host:       "192.0.2.1",
		Port:       2222,
		User:       "ops",
		KeyFile:    "/keys/id_ed25519",
		KnownHosts: "/keys/known_hosts",
	}
	unknownErr := annotateHandshakeError("192.0.2.1:2222", cfg, &knownhosts.KeyError{})
	for _, want := range []string{"host key not found", "ssh -p 2222 ops@192.0.2.1", "--known-hosts"} {
		if !strings.Contains(unknownErr.Error(), want) {
			t.Fatalf("unknown host key error %q missing %q", unknownErr.Error(), want)
		}
	}

	mismatchErr := annotateHandshakeError("192.0.2.1:2222", cfg, &knownhosts.KeyError{Want: []knownhosts.KnownKey{{Filename: cfg.KnownHosts}}})
	if !strings.Contains(mismatchErr.Error(), "does not match") {
		t.Fatalf("mismatch host key error missing hint: %q", mismatchErr.Error())
	}

	authErr := annotateHandshakeError("192.0.2.1:2222", cfg, errors.New("ssh: unable to authenticate, attempted methods [none publickey]"))
	for _, want := range []string{`--user "ops"`, `--key-file "/keys/id_ed25519"`} {
		if !strings.Contains(authErr.Error(), want) {
			t.Fatalf("auth error %q missing %q", authErr.Error(), want)
		}
	}
}
