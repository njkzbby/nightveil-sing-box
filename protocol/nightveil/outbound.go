package nightveil

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	nvauth "github.com/nightveil/nv/pkg/auth"
	nvproto "github.com/nightveil/nv/pkg/protocol"
	nvsec "github.com/nightveil/nv/pkg/security"
	nvxhttp "github.com/nightveil/nv/pkg/xhttp"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.NightveilOutboundOptions](registry, C.TypeNightveil, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger     log.ContextLogger
	options    option.NightveilOutboundOptions
	clientAuth *nvauth.ClientX25519
	proto      *nvproto.Client
	serverURL  string
	xhttpCfg   nvxhttp.Config
	utlsCfg    nvsec.UTLSConfig
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.NightveilOutboundOptions) (adapter.Outbound, error) {
	serverPubKey, err := nvauth.DecodeKey(options.ServerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("nightveil: invalid server_public_key: %w", err)
	}

	shortID, err := hex.DecodeString(options.ShortID)
	if err != nil {
		return nil, fmt.Errorf("nightveil: invalid short_id: %w", err)
	}

	fingerprint := options.TLSFingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	sni := options.SNI
	if sni == "" {
		sni = options.Server
	}

	// Per-user key
	var userPriv, userPub [32]byte
	if options.UserPrivateKey != "" {
		userPriv, _ = nvauth.DecodeKey(options.UserPrivateKey)
		userPub, _ = nvauth.DerivePublicKey(userPriv)
	} else {
		userPriv, userPub, _ = nvauth.GenerateUserKeypair()
	}

	return &Outbound{
		Adapter: outbound.NewAdapter(C.TypeNightveil, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		logger:  logger,
		options: options,
		clientAuth: &nvauth.ClientX25519{
			ServerPublicKey: serverPubKey,
			UserPrivateKey:  userPriv,
			UserPublicKey:   userPub,
			ShortID:         shortID,
		},
		proto:     nvproto.NewClient(),
		serverURL: fmt.Sprintf("https://%s:%d", options.Server, options.ServerPort),
		xhttpCfg: nvxhttp.Config{
			PathPrefix:     options.PathPrefix,
			UploadPath:     options.UploadPath,
			DownloadPath:   options.DownloadPath,
			SessionKeyName: options.SessionKeyName,
			MaxChunkSize:   options.MaxChunkSize,
		},
		utlsCfg: nvsec.UTLSConfig{
			ServerName:  sni,
			Fingerprint: fingerprint,
			SkipVerify:  options.SkipVerify,
		},
	}, nil
}

// tunnelConn is a tunnel connection with Read/Write/Close + net.Addr.
type tunnelConn interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
}

// dialTunnel creates a new XHTTP tunnel connection.
func (h *Outbound) dialTunnel(ctx context.Context) (tunnelConn, error) {
	httpClient := nvsec.NewUTLSHTTPClient(h.utlsCfg)
	xhttpClient := nvxhttp.NewClient(h.serverURL, h.xhttpCfg, h.clientAuth, httpClient)

	var sessionID [16]byte
	rand.Read(sessionID[:])

	return xhttpClient.Dial(ctx, sessionID)
}

// DialContext establishes a TCP tunnel connection.
func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	h.logger.InfoContext(ctx, "nightveil TCP to ", destination)

	tunnelConn, err := h.dialTunnel(ctx)
	if err != nil {
		return nil, fmt.Errorf("nightveil dial: %w", err)
	}

	req := &nvproto.Request{
		Command: nvproto.CmdConnect,
		Host:    destination.AddrString(),
		Port:    destination.Port,
	}
	if err := h.proto.Handshake(ctx, tunnelConn, req); err != nil {
		tunnelConn.Close()
		return nil, fmt.Errorf("nightveil handshake: %w", err)
	}

	return &nvConn{tunnelConn: tunnelConn, remote: destination.TCPAddr()}, nil
}

// ListenPacket establishes a UDP relay tunnel.
func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "nightveil UDP to ", destination)

	tunnelConn, err := h.dialTunnel(ctx)
	if err != nil {
		return nil, fmt.Errorf("nightveil udp dial: %w", err)
	}

	// Send UDP ASSOCIATE command
	req := &nvproto.Request{
		Command: nvproto.CmdUDP,
		Host:    destination.AddrString(),
		Port:    destination.Port,
	}
	if err := h.proto.Handshake(ctx, tunnelConn, req); err != nil {
		tunnelConn.Close()
		return nil, fmt.Errorf("nightveil udp handshake: %w", err)
	}

	// Create UDP relay over the tunnel
	relay := nvproto.NewUDPRelay(tunnelConn)

	return &nvPacketConn{
		relay:       relay,
		tunnelConn:  tunnelConn,
		destination: destination,
	}, nil
}

func (h *Outbound) Close() error { return nil }

// --- TCP connection wrapper ---

type nvConn struct {
	tunnelConn tunnelConn
	remote     net.Addr
}

func (c *nvConn) Read(b []byte) (int, error)         { return c.tunnelConn.Read(b) }
func (c *nvConn) Write(b []byte) (int, error)        { return c.tunnelConn.Write(b) }
func (c *nvConn) Close() error                       { return c.tunnelConn.Close() }
func (c *nvConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *nvConn) RemoteAddr() net.Addr               { return c.remote }
func (c *nvConn) SetDeadline(t time.Time) error      { return nil }
func (c *nvConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *nvConn) SetWriteDeadline(t time.Time) error { return nil }

// --- UDP PacketConn wrapper ---

type nvPacketConn struct {
	relay       *nvproto.UDPRelay
	tunnelConn  tunnelConn
	destination M.Socksaddr
}

// ReadFrom reads a UDP datagram from the tunnel relay.
func (c *nvPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	msg, err := c.relay.ReadMessage()
	if err != nil {
		return 0, nil, err
	}

	n := copy(p, msg.Payload)

	// Build source address from message
	addr := msgToUDPAddr(msg)
	return n, addr, nil
}

// WriteTo sends a UDP datagram through the tunnel relay.
func (c *nvPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	host, port := addrToHostPort(addr, c.destination)

	msg := &nvproto.UDPMessage{
		Host:    host,
		Port:    port,
		Payload: p,
	}
	if err := c.relay.WriteMessage(msg); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *nvPacketConn) Close() error                       { return c.tunnelConn.Close() }
func (c *nvPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (c *nvPacketConn) SetDeadline(t time.Time) error      { return nil }
func (c *nvPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *nvPacketConn) SetWriteDeadline(t time.Time) error { return nil }

// --- helpers ---

func msgToUDPAddr(msg *nvproto.UDPMessage) *net.UDPAddr {
	ip := net.ParseIP(msg.Host)
	if ip == nil {
		// Domain — resolve (best effort)
		ips, err := net.LookupIP(msg.Host)
		if err == nil && len(ips) > 0 {
			ip = ips[0]
		} else {
			ip = net.IPv4(0, 0, 0, 0)
		}
	}
	return &net.UDPAddr{IP: ip, Port: int(msg.Port)}
}

func addrToHostPort(addr net.Addr, fallback M.Socksaddr) (string, uint16) {
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		return udpAddr.IP.String(), uint16(udpAddr.Port)
	}
	if addrPort, ok := addr.(interface{ AddrPort() netip.AddrPort }); ok {
		ap := addrPort.AddrPort()
		return ap.Addr().String(), ap.Port()
	}
	// Fallback to destination from handshake
	return fallback.AddrString(), fallback.Port
}
