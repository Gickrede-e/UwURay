package xmc

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"math"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// maxPaddingDelayMilliseconds keeps the millisecond value convertible to a
// time.Duration on every platform.
const maxPaddingDelayMilliseconds = int64(math.MaxInt64 / int64(time.Millisecond))

// MaxLegacyPasswordLength is the longest pre-shared password the login can
// carry. The verify token (4 random bytes) and the password travel together in
// one RSA-1024 PKCS#1 v1.5 block, which holds at most 128-11 bytes.
const MaxLegacyPasswordLength = 128 - 11 - 4

// ParseYggdrasilServerKey checks the configured transport identity before any
// probe or login. The Encryption Request carries the DER in a Bytes field.
func ParseYggdrasilServerKey(der []byte) (*rsa.PublicKey, error) {
	if len(der) == 0 {
		return nil, fmt.Errorf("missing yggdrasil rsaPublicKey")
	}
	if len(der) >= 1024 {
		return nil, fmt.Errorf("yggdrasil rsaPublicKey must contain fewer than 1024 bytes of PKIX DER")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	key, ok := parsed.(*rsa.PublicKey)
	if err != nil || !ok || key.N.Bit(0) == 0 || key.E < 3 || key.E%2 == 0 || key.E > math.MaxInt32 {
		return nil, fmt.Errorf("invalid yggdrasil rsaPublicKey: expected a PKIX RSA public key")
	}
	if key.N.BitLen() < 2048 {
		return nil, fmt.Errorf("yggdrasil RSA key must be at least 2048 bits")
	}
	return key, nil
}

func (c *Config) wrapClientAuth() (*yggdrasilAuth, error) {
	if c.Yggdrasil == nil {
		return nil, nil
	}
	if len(c.RsaPrivateKey) != 0 {
		return nil, fmt.Errorf("yggdrasil rsaPrivateKey is only allowed on the server")
	}
	if _, err := ParseYggdrasilServerKey(c.RsaPublicKey); err != nil {
		return nil, err
	}
	return yggdrasilAuthFor(
		c.Yggdrasil.Api,
		c.Yggdrasil.Username,
		c.Yggdrasil.Password,
		c.Yggdrasil.Player,
	)
}

// gameVersion resolves an explicitly configured protocol row. A configured
// value has to be a known row, because a guessed packet id breaks the login in a
// way that looks like a network failure.
func (c *Config) gameVersion() (protocolVersion, error) {
	if err := ValidateProtocolVersion(c.ProtocolVersion); err != nil {
		return protocolVersion{}, err
	}
	if c.ProtocolVersion == 0 {
		return latestProtocolVersion, nil
	}
	version, _ := protocolVersionByNumber(Varint(c.ProtocolVersion))
	return version, nil
}

// clientProtocol resolves the row the client advertises in its handshake. A
// configured protocol_version is used as-is; zero asks the peer for its status,
// because a vanilla server rejects a client that names another version, and the
// status response carries the version its login expects.
//
// The probe is cached per destination, so a normal connection pays it once in a
// while rather than on every dial. A peer that does not answer status (or is
// behind another transport) falls back to the newest row, which is what a
// client of the newest release sends.
func (c *Config) clientProtocol(ctx context.Context, dest *net.Destination, dialer *internet.MaskDialer) (protocolVersion, error) {
	if err := ValidateProtocolVersion(c.ProtocolVersion); err != nil {
		return protocolVersion{}, err
	}
	if c.ProtocolVersion != 0 {
		return c.gameVersion()
	}

	number, name, err := detectProtocolVersion(ctx, dest, c.Hostname, dialer)
	if err != nil {
		if ctx.Err() != nil {
			return protocolVersion{}, ctx.Err()
		}
		errors.LogWarning(ctx, "XMC: cannot detect the peer's protocol version (", err, "), advertising ", latestProtocolVersion.name, " (", latestProtocolVersion.number, "); set protocolVersion to pin it")
		return latestProtocolVersion, nil
	}
	version, ok := protocolVersionByNumber(number)
	if !ok {
		return protocolVersion{}, fmt.Errorf("the peer reports Minecraft %q (protocol %d), which is not in the supported table (%s); set protocolVersion to override the detection", name, number, protocolVersionRange())
	}
	return version, nil
}

func (c *Config) WrapConnClient(ctx context.Context, conn net.Conn, dest *net.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	profiles, err := profilesFromConfig(c.Profiles)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	paddingSchedule, err := c.paddingSchedule(true)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	dataChannel, paddingChannel, err := c.ChannelIDs()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	auth, err := c.wrapClientAuth()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	if auth == nil && len(profiles) == 0 {
		return nil, fmt.Errorf("minecraft finalmask: empty profiles")
	}

	protocol, err := c.clientProtocol(ctx, dest, dialer)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	cc, err := newClientConn(ctx, dialer.Owner(), conn, protocol, profiles, c.Password, c.RsaPublicKey, c.Hostname, paddingSchedule, auth, dataChannel, paddingChannel)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	return cc, nil
}

func (c *Config) WrapConnServer(ctx context.Context, conn net.Conn) (net.Conn, error) {
	profiles, err := profilesFromConfig(c.Profiles)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	paddingSchedule, err := c.paddingSchedule(false)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	dataChannel, paddingChannel, err := c.ChannelIDs()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	var (
		verifier       *yggdrasilVerifier
		yggdrasilAllow map[UUID]string
	)
	if c.Yggdrasil != nil {
		if c.Yggdrasil.Username != "" || c.Yggdrasil.Password != "" {
			return nil, fmt.Errorf("minecraft finalmask: yggdrasil credentials are only allowed on the client")
		}
		verifier, err = yggdrasilVerifierFor(c.Yggdrasil.Api)
		if err != nil {
			return nil, fmt.Errorf("minecraft finalmask: %w", err)
		}
		yggdrasilAllow, err = yggdrasilAllowFromConfig(c.Yggdrasil.Allow)
		if err != nil {
			return nil, fmt.Errorf("minecraft finalmask: %w", err)
		}
	}
	if verifier == nil && len(profiles) == 0 {
		return nil, fmt.Errorf("minecraft finalmask: empty profiles")
	}

	// The server presents one release: its status reports it and its login
	// rejects every other protocol version, exactly like the vanilla server it
	// imitates. Zero selects the newest row.
	protocol, err := c.gameVersion()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	cc, err := wrapConnServer(ctx, conn, protocol, profiles, c.Password, c.RsaPrivateKey, c.RsaPublicKey, paddingSchedule, verifier, yggdrasilAllow, dataChannel, paddingChannel)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	return cc, nil
}

// ValidatePadding checks the configured startup turns (including their bounds)
// without selecting a built-in preset.
func (c *Config) ValidatePadding() error {
	if c.NoPadding {
		if len(c.Paddings) != 0 {
			return fmt.Errorf("padding is disabled and configured at the same time")
		}
		return nil
	}
	_, err := paddingScheduleFromConfig(c.Paddings)
	return err
}

// paddingSchedule selects the padding turns for one connection. An explicit
// empty configuration disables padding; an absent one keeps the built-in
// preset.
//
// A configured list is the complete schedule, not a replacement for its startup
// part: the built-in preset also carries a Play-state join tail, and that tail
// runs only with the preset. A user who captured their own login decides the
// whole shape, including whether it has a tail.
func (c *Config) paddingSchedule(isClient bool) ([]paddingTurn, error) {
	if c.NoPadding {
		if len(c.Paddings) != 0 {
			return nil, fmt.Errorf("padding is disabled and configured at the same time")
		}
		return nil, nil
	}
	if len(c.Paddings) > 0 {
		return paddingScheduleFromConfig(c.Paddings)
	}
	if isClient {
		return newClientPaddingSchedule2612()
	}
	return newServerPaddingSchedule2612()
}

// paddingScheduleFromConfig builds the complete schedule from a configured list.
// The list replaces the preset entirely, including its Play-state join tail.
func paddingScheduleFromConfig(paddings []*Padding) ([]paddingTurn, error) {
	if len(paddings) == 0 {
		return nil, nil
	}
	if len(paddings) > maxPaddingTurns {
		return nil, fmt.Errorf("too many padding turns: %d (at most %d)", len(paddings), maxPaddingTurns)
	}
	var totalLength, totalDelayMilliseconds int64
	schedule := make([]paddingTurn, len(paddings))
	for i, turn := range paddings {
		if turn == nil || turn.LengthMin < 1 || turn.LengthMax < turn.LengthMin || turn.LengthMax > maxPaddingTurnLength {
			return nil, fmt.Errorf("invalid padding length range at turn %d", i)
		}
		if turn.DelayMin < 0 || turn.DelayMax < turn.DelayMin {
			return nil, fmt.Errorf("invalid padding delay range %d-%d at turn %d (must be non-negative and ordered)", turn.DelayMin, turn.DelayMax, i)
		}
		if turn.DelayMax > maxPaddingDelayMilliseconds {
			return nil, fmt.Errorf("padding delay range %d-%d at turn %d is too large", turn.DelayMin, turn.DelayMax, i)
		}
		totalLength += turn.LengthMax
		if totalLength > maxPaddingTotalLength {
			return nil, fmt.Errorf("padding turns are longer than %d bytes in total", maxPaddingTotalLength)
		}
		totalDelayMilliseconds += turn.DelayMax
		if totalDelayMilliseconds > int64(maxPaddingScheduleDelay/time.Millisecond) {
			return nil, fmt.Errorf("padding pauses are longer than %s in total", maxPaddingScheduleDelay)
		}
		var direction paddingDirection
		switch turn.Direction {
		case 1:
			direction = paddingClientToServer
		case 2:
			direction = paddingServerToClient
		default:
			return nil, fmt.Errorf("invalid padding direction %d at turn %d (1=client-to-server, 2=server-to-client)", turn.Direction, i)
		}
		schedule[i] = paddingTurn{
			direction: direction,
			minLength: int(turn.LengthMin),
			maxLength: int(turn.LengthMax),
			delay: paddingDelayRange{
				min: time.Duration(turn.DelayMin) * time.Millisecond,
				max: time.Duration(turn.DelayMax) * time.Millisecond,
			},
		}
	}
	// The first turn includes the two-byte Login Acknowledged packet.
	if err := validatePaddingSchedule(schedule, 2); err != nil {
		return nil, err
	}
	return schedule, nil
}
