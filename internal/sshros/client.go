package sshros

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/profemzy/routerctl/internal/config"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

// DefaultMaxResponseBytes bounds every menu read so unbounded output cannot exhaust memory.
const DefaultMaxResponseBytes = 4 * 1024 * 1024

// Reader is the narrow, read-only byte transport seam for v0.1.
type Reader interface {
	ReadJSON(ctx context.Context, menu Menu) ([]byte, error)
	Close() error
}

// Client manages one persistent SSH connection and opens one fresh ssh.Session per menu read.
// There is no mid-snapshot reconnect: any connection loss fails fast to keep snapshots consistent.
type Client struct {
	conn           *ssh.Client
	agentConn      net.Conn
	commandTimeout time.Duration
	maxBytes       int64
	warnf          func(format string, args ...any)
}

type Option func(*Client)

func WithMaxBytes(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxBytes = n
		}
	}
}

func WithWarnLogger(fn func(format string, args ...any)) Option {
	return func(c *Client) {
		c.warnf = fn
	}
}

// Dial opens one persistent key-authenticated SSH connection with strict known_hosts checking.
func Dial(ctx context.Context, cfg config.ConnectionConfig, opts ...Option) (*Client, error) {
	if err := cfg.ValidateForSSH(); err != nil {
		return nil, err
	}
	hostKeyCB, err := knownhosts.New(cfg.KnownHosts)
	if err != nil {
		return nil, fmt.Errorf("load known_hosts %s: %w (hint: pass --known-hosts / %s, or seed the host key with: %s)",
			cfg.KnownHosts, err, config.EnvKnownHosts, sshSeedCommand(cfg))
	}
	authMethods, agentConn, err := buildKeyAuth(cfg.KeyFile)
	if err != nil {
		return nil, err
	}
	if len(authMethods) == 0 {
		if agentConn != nil {
			_ = agentConn.Close()
		}
		return nil, fmt.Errorf("no SSH key auth methods available (checked SSH_AUTH_SOCK and %s; hint: pass --key-file / %s or load your key into ssh-agent)",
			cfg.KeyFile, config.EnvKeyFile)
	}

	sshCfg := &ssh.ClientConfig{
		User:            cfg.User,
		Auth:            authMethods,
		HostKeyCallback: hostKeyCB,
		Timeout:         cfg.DialTimeout,
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: cfg.DialTimeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if agentConn != nil {
			_ = agentConn.Close()
		}
		return nil, fmt.Errorf("dial %s: %w (hint: verify --host %s --port %d and that SSH is reachable on the router)",
			addr, err, cfg.Host, cfg.Port)
	}

	type handshakeRes struct {
		c     ssh.Conn
		chans <-chan ssh.NewChannel
		reqs  <-chan *ssh.Request
		err   error
	}
	done := make(chan handshakeRes, 1)
	go func() {
		c, ch, rq, err := ssh.NewClientConn(rawConn, addr, sshCfg)
		done <- handshakeRes{c: c, chans: ch, reqs: rq, err: err}
	}()

	var hs handshakeRes
	select {
	case hs = <-done:
	case <-ctx.Done():
		_ = rawConn.Close()
		if agentConn != nil {
			_ = agentConn.Close()
		}
		return nil, fmt.Errorf("ssh handshake %s canceled: %w", addr, ctx.Err())
	}
	if hs.err != nil {
		_ = rawConn.Close()
		if agentConn != nil {
			_ = agentConn.Close()
		}
		return nil, annotateHandshakeError(addr, cfg, hs.err)
	}

	client := &Client{
		conn:           ssh.NewClient(hs.c, hs.chans, hs.reqs),
		agentConn:      agentConn,
		commandTimeout: cfg.CommandTimeout,
		maxBytes:       DefaultMaxResponseBytes,
	}
	for _, opt := range opts {
		opt(client)
	}
	return client, nil
}

func buildKeyAuth(keyFile string) ([]ssh.AuthMethod, net.Conn, error) {
	var signers []ssh.Signer
	seenFP := make(map[string]bool)
	addSigner := func(s ssh.Signer) {
		if s == nil {
			return
		}
		fp := ssh.FingerprintSHA256(s.PublicKey())
		if seenFP[fp] {
			return
		}
		seenFP[fp] = true
		signers = append(signers, s)
	}

	var agentConn net.Conn
	if sock := strings.TrimSpace(os.Getenv("SSH_AUTH_SOCK")); sock != "" {
		if conn, err := net.Dial("unix", sock); err == nil {
			agentConn = conn
			if agentSigners, err := agent.NewClient(conn).Signers(); err == nil {
				for _, s := range agentSigners {
					addSigner(s)
				}
			}
		}
	}

	if strings.TrimSpace(keyFile) != "" {
		raw, err := os.ReadFile(keyFile)
		if err == nil {
			signer, parseErr := ssh.ParsePrivateKey(raw)
			if parseErr == nil {
				addSigner(signer)
			} else if len(signers) == 0 {
				if agentConn != nil {
					_ = agentConn.Close()
				}
				return nil, nil, fmt.Errorf("parse SSH key %s: %w (hint: pass --key-file / %s or add a passphrase-protected key to ssh-agent)",
					keyFile, parseErr, config.EnvKeyFile)
			}
		} else if !errors.Is(err, os.ErrNotExist) && len(signers) == 0 {
			if agentConn != nil {
				_ = agentConn.Close()
			}
			return nil, nil, fmt.Errorf("read SSH key %s: %w (hint: check file permissions or pass --key-file / %s)",
				keyFile, err, config.EnvKeyFile)
		}
	}

	if len(signers) == 0 {
		return nil, agentConn, nil
	}
	return []ssh.AuthMethod{ssh.PublicKeys(signers...)}, agentConn, nil
}

func sshSeedCommand(cfg config.ConnectionConfig) string {
	user := cfg.User
	if user == "" {
		user = config.DefaultUser
	}
	if cfg.Port != 0 && cfg.Port != config.DefaultPort {
		return fmt.Sprintf("ssh -p %d %s@%s", cfg.Port, user, cfg.Host)
	}
	return fmt.Sprintf("ssh %s@%s", user, cfg.Host)
}

func annotateHandshakeError(addr string, cfg config.ConnectionConfig, err error) error {
	var keyErr *knownhosts.KeyError
	if errors.As(err, &keyErr) {
		if len(keyErr.Want) == 0 {
			return fmt.Errorf("ssh handshake %s: %w (hint: host key not found in %s; verify and seed it with: %s, or pass --known-hosts)",
				addr, err, cfg.KnownHosts, sshSeedCommand(cfg))
		}
		return fmt.Errorf("ssh handshake %s: %w (hint: host key in %s does not match %s; verify the router identity before updating known_hosts)",
			addr, err, cfg.KnownHosts, cfg.Host)
	}
	if strings.Contains(err.Error(), "unable to authenticate") {
		return fmt.Errorf("ssh handshake %s: %w (hint: verify --user %q and --key-file %q / ssh-agent keys are authorized on the router)",
			addr, err, cfg.User, cfg.KeyFile)
	}
	return fmt.Errorf("ssh handshake %s: %w", addr, err)
}

func (c *Client) Close() error {
	var firstErr error
	if c.conn != nil {
		if err := c.conn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		c.conn = nil
	}
	if c.agentConn != nil {
		if err := c.agentConn.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		c.agentConn = nil
	}
	return firstErr
}

// ReadJSON executes one allowlisted read-only RouterOS menu serialization over a fresh SSH session.
func (c *Client) ReadJSON(ctx context.Context, menu Menu) ([]byte, error) {
	if err := ValidateMenu(menu); err != nil {
		return nil, err
	}
	if c.conn == nil {
		return nil, errors.New("ssh client is closed")
	}
	begin, end, err := newSentinelPair()
	if err != nil {
		return nil, err
	}
	cmd, err := BuildReadCommand(menu, begin, end)
	if err != nil {
		return nil, err
	}

	cmdCtx, cancel := context.WithTimeout(ctx, c.commandTimeout)
	defer cancel()

	sess, err := c.conn.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open ssh session for %s: %w", menu, err)
	}
	defer sess.Close()

	stdoutPipe, err := sess.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe for %s: %w", menu, err)
	}
	stderrPipe, err := sess.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("stderr pipe for %s: %w", menu, err)
	}

	if err := sess.Start(cmd); err != nil {
		return nil, fmt.Errorf("start command for %s: %w", menu, err)
	}

	type readRes struct {
		stdout   []byte
		stderr   []byte
		overflow bool
		waitErr  error
	}
	resCh := make(chan readRes, 1)
	go func() {
		out, oErr := io.ReadAll(io.LimitReader(stdoutPipe, c.maxBytes+1))
		if int64(len(out)) > c.maxBytes {
			// Close the session immediately so an oversized remote stream cannot deadlock on SSH flow control during Wait().
			_ = sess.Close()
			resCh <- readRes{
				overflow: true,
			}
			return
		}
		errOut, _ := io.ReadAll(io.LimitReader(stderrPipe, 64*1024))
		wErr := sess.Wait()
		if oErr != nil && wErr == nil {
			wErr = oErr
		}
		resCh <- readRes{
			stdout:   out,
			stderr:   errOut,
			overflow: false,
			waitErr:  wErr,
		}
	}()

	var res readRes
	select {
	case res = <-resCh:
	case <-cmdCtx.Done():
		_ = sess.Close()
		return nil, fmt.Errorf("read %s timed out or canceled: %w", menu, cmdCtx.Err())
	}

	if res.overflow {
		return nil, fmt.Errorf("menu %s output exceeded maximum size cap of %d bytes", menu, c.maxBytes)
	}
	if len(bytes.TrimSpace(res.stderr)) > 0 && c.warnf != nil {
		c.warnf("ssh stderr while reading %s (ignored unless framing/exit failed): %d bytes", menu, len(res.stderr))
	}
	if res.waitErr != nil {
		return nil, fmt.Errorf("ssh command failed for %s: %w", menu, res.waitErr)
	}

	payload, err := ExtractFramedJSON(res.stdout, begin, end)
	if err != nil {
		return nil, fmt.Errorf("menu %s framing/JSON validation failed: %w", menu, err)
	}
	return payload, nil
}

func newSentinelPair() (string, string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("generate sentinel nonce: %w", err)
	}
	nonce := hex.EncodeToString(buf[:])
	return "__ROUTERCTL_BEGIN_" + nonce + "__", "__ROUTERCTL_END_" + nonce + "__", nil
}

// ExtractFramedJSON strictly extracts a JSON payload bounded by exact sentinel lines.
// Any non-empty text outside the sentinels, duplicate sentinels, missing sentinels, or invalid JSON fails closed.
func ExtractFramedJSON(raw []byte, beginSentinel, endSentinel string) ([]byte, error) {
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")

	beginIdx := -1
	endIdx := -1
	for i, line := range lines {
		if line == beginSentinel {
			if beginIdx != -1 {
				return nil, errors.New("duplicate begin sentinel")
			}
			beginIdx = i
		}
		if line == endSentinel {
			if endIdx != -1 {
				return nil, errors.New("duplicate end sentinel")
			}
			endIdx = i
		}
	}
	if beginIdx == -1 {
		return nil, errors.New("missing begin sentinel (RouterOS may have emitted an error)")
	}
	if endIdx == -1 {
		return nil, errors.New("missing end sentinel (output may be truncated or errored)")
	}
	if endIdx <= beginIdx {
		return nil, errors.New("end sentinel appeared before begin sentinel")
	}

	for i := 0; i < beginIdx; i++ {
		if strings.TrimSpace(lines[i]) != "" {
			return nil, fmt.Errorf("unexpected output before begin sentinel on line %d", i+1)
		}
	}
	for i := endIdx + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "" {
			return nil, fmt.Errorf("unexpected output after end sentinel on line %d", i+1)
		}
	}

	body := strings.TrimSpace(strings.Join(lines[beginIdx+1:endIdx], "\n"))
	if body == "" {
		return nil, errors.New("empty JSON body between sentinels")
	}
	payload := []byte(body)
	if !json.Valid(payload) {
		return nil, errors.New("payload between sentinels is not valid JSON")
	}
	return payload, nil
}
