package smb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/Azure/go-ntlmssp"
	"github.com/mbaybarsk/openbadger/internal/credentials"
)

const (
	DefaultPort    = 445
	defaultTimeout = 3 * time.Second

	smb2HeaderSize               = 64
	smb2CommandNegotiate         = 0x0000
	smb2CommandSessionSetup      = 0x0001
	statusSuccess                = 0x00000000
	statusMoreProcessingRequired = 0xC0000016
	statusLogonFailure           = 0xC000006D
	statusAccountLockedOut       = 0xC0000234
	statusAccessDenied           = 0xC0000022

	ntlmFlagNegotiateVersion = 0x02000000
	avIDEndOfList            = 0x0000
	avIDNbComputerName       = 0x0001
	avIDNbDomainName         = 0x0002
	avIDDnsComputerName      = 0x0003
	avIDDnsDomainName        = 0x0004
)

var (
	ErrNoResponse     = errors.New("smb no response")
	ErrAuthentication = errors.New("smb authentication failed")

	smb2Magic    = []byte{0xFE, 'S', 'M', 'B'}
	ntlmsspMagic = []byte{'N', 'T', 'L', 'M', 'S', 'S', 'P', 0x00}
)

type Request struct {
	Target     string
	Port       int
	Timeout    time.Duration
	Credential *credentials.SMBProfile
}

type Result struct {
	Hostname      string
	FQDN          string
	Domain        string
	DNSDomain     string
	OSName        string
	OSVersion     string
	BuildNumber   string
	Dialect       string
	ServerGUID    string
	Authenticated bool
	AuthError     string
}

type Collector interface {
	Collect(ctx context.Context, request Request) (Result, error)
}

type collector struct{}

func NewCollector() Collector {
	return collector{}
}

func (collector) Collect(ctx context.Context, request Request) (Result, error) {
	target := strings.TrimSpace(request.Target)
	if target == "" {
		return Result{}, fmt.Errorf("smb target is required")
	}

	timeout := request.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	port := request.Port
	if port <= 0 && request.Credential != nil {
		port = request.Credential.Port
	}
	if port <= 0 {
		port = DefaultPort
	}

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(target, strconv.Itoa(port)))
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrNoResponse, err)
	}
	defer conn.Close()

	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	// 1. SMB2 NEGOTIATE
	if err := writeNBSSPacket(conn, buildNegotiatePacket(0)); err != nil {
		return Result{}, fmt.Errorf("smb negotiate write: %w", err)
	}
	negResp, err := readNBSSPacket(conn)
	if err != nil {
		return Result{}, fmt.Errorf("%w: smb negotiate read: %v", ErrNoResponse, err)
	}
	dialect, serverGUID, err := parseNegotiateResponse(negResp)
	if err != nil {
		return Result{}, err
	}

	// 2. SMB2 SESSION_SETUP with NTLMSSP Type 1 (NEGOTIATE_MESSAGE)
	domainHint := ""
	if request.Credential != nil {
		domainHint = strings.TrimSpace(request.Credential.Domain)
	}
	type1, err := ntlmssp.NewNegotiateMessage(domainHint, "")
	if err != nil {
		return Result{}, fmt.Errorf("build ntlm negotiate message: %w", err)
	}

	if err := writeNBSSPacket(conn, buildSessionSetupPacket(1, 0, type1)); err != nil {
		return Result{}, fmt.Errorf("smb session setup write: %w", err)
	}
	ssResp, err := readNBSSPacket(conn)
	if err != nil {
		return Result{}, fmt.Errorf("%w: smb session setup read: %v", ErrNoResponse, err)
	}

	sessionID, status, secBuf, err := parseSessionSetupResponse(ssResp)
	if err != nil {
		return Result{}, err
	}

	result := Result{
		Dialect:    dialect,
		ServerGUID: serverGUID,
	}

	ntlmChallenge := extractNTLMSSP(secBuf)
	if len(ntlmChallenge) > 0 {
		info := parseNTLMChallenge(ntlmChallenge)
		result.Hostname = info.Hostname
		result.FQDN = info.FQDN
		result.Domain = info.Domain
		result.DNSDomain = info.DNSDomain
		result.OSName = info.OSName
		result.OSVersion = info.OSVersion
		result.BuildNumber = info.BuildNumber
	}

	// 3. Optional authenticated verification if username is provided
	if request.Credential != nil && strings.TrimSpace(request.Credential.Username) != "" {
		if status != statusMoreProcessingRequired || len(ntlmChallenge) == 0 {
			return result, fmt.Errorf("%w: server did not issue NTLM challenge", ErrAuthentication)
		}

		user := strings.TrimSpace(request.Credential.Username)
		if d := strings.TrimSpace(request.Credential.Domain); d != "" && !strings.Contains(user, `\`) && !strings.Contains(user, "@") {
			user = d + `\` + user
		}
		type3, err := ntlmssp.ProcessChallenge(ntlmChallenge, user, request.Credential.Password, false)
		if err != nil {
			return result, fmt.Errorf("%w: %v", ErrAuthentication, err)
		}

		if err := writeNBSSPacket(conn, buildSessionSetupPacket(2, sessionID, type3)); err != nil {
			return result, fmt.Errorf("smb auth write: %w", err)
		}
		authResp, err := readNBSSPacket(conn)
		if err != nil {
			return result, fmt.Errorf("smb auth read: %w", err)
		}
		_, authStatus, _, err := parseSessionSetupResponse(authResp)
		if err != nil {
			return result, err
		}

		switch authStatus {
		case statusSuccess:
			result.Authenticated = true
		case statusLogonFailure:
			return result, fmt.Errorf("%w: invalid username or password", ErrAuthentication)
		case statusAccountLockedOut:
			return result, fmt.Errorf("%w: account is locked out", ErrAuthentication)
		case statusAccessDenied:
			return result, fmt.Errorf("%w: access denied", ErrAuthentication)
		default:
			return result, fmt.Errorf("%w: NTSTATUS 0x%08x", ErrAuthentication, authStatus)
		}
	}

	return result, nil
}

func writeNBSSPacket(w io.Writer, payload []byte) error {
	header := make([]byte, 4)
	n := len(payload)
	header[0] = 0x00
	header[1] = byte((n >> 16) & 0xFF)
	header[2] = byte((n >> 8) & 0xFF)
	header[3] = byte(n & 0xFF)
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readNBSSPacket(r io.Reader) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(r, header); err != nil {
		return nil, err
	}
	length := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if length <= 0 || length > 1<<20 {
		return nil, fmt.Errorf("invalid smb packet length %d", length)
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func buildSMB2Header(command uint16, messageID uint64, sessionID uint64) []byte {
	hdr := make([]byte, smb2HeaderSize)
	copy(hdr[0:4], smb2Magic)
	binary.LittleEndian.PutUint16(hdr[4:6], smb2HeaderSize)
	binary.LittleEndian.PutUint16(hdr[6:8], 1) // CreditCharge
	binary.LittleEndian.PutUint16(hdr[12:14], command)
	binary.LittleEndian.PutUint16(hdr[14:16], 31) // CreditRequest
	binary.LittleEndian.PutUint64(hdr[24:32], messageID)
	binary.LittleEndian.PutUint64(hdr[40:48], sessionID)
	return hdr
}

func buildNegotiatePacket(messageID uint64) []byte {
	// Advertise SMB 2.0.2 through 3.0.2 (SMB 3.1.1 requires NegotiateContexts).
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	body := make([]byte, 36+len(dialects)*2)
	binary.LittleEndian.PutUint16(body[0:2], 36)
	binary.LittleEndian.PutUint16(body[2:4], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(body[4:6], 1) // SecurityMode: Signing enabled
	// ClientGUID (bytes 12..28): fixed non-zero client identifier
	copy(body[12:28], []byte("OPENBADGER-SMB2!"))
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(body[36+i*2:38+i*2], d)
	}
	return append(buildSMB2Header(smb2CommandNegotiate, messageID, 0), body...)
}

func buildSessionSetupPacket(messageID uint64, sessionID uint64, secBuf []byte) []byte {
	body := make([]byte, 24+len(secBuf))
	binary.LittleEndian.PutUint16(body[0:2], 25) // StructureSize
	body[2] = 0                                  // Flags
	body[3] = 1                                  // SecurityMode: Signing enabled
	binary.LittleEndian.PutUint32(body[4:8], 1)  // Capabilities: DFS
	binary.LittleEndian.PutUint16(body[12:14], uint16(smb2HeaderSize+24))
	binary.LittleEndian.PutUint16(body[14:16], uint16(len(secBuf)))
	copy(body[24:], secBuf)
	return append(buildSMB2Header(smb2CommandSessionSetup, messageID, sessionID), body...)
}

func parseNegotiateResponse(pkt []byte) (dialect string, serverGUID string, err error) {
	if len(pkt) < smb2HeaderSize+24 || !bytes.Equal(pkt[0:4], smb2Magic) {
		return "", "", fmt.Errorf("invalid smb2 negotiate response")
	}
	status := binary.LittleEndian.Uint32(pkt[8:12])
	if status != statusSuccess {
		return "", "", fmt.Errorf("smb2 negotiate failed with NTSTATUS 0x%08x", status)
	}
	body := pkt[smb2HeaderSize:]
	dialectCode := binary.LittleEndian.Uint16(body[4:6])
	dialect = formatSMBDialect(dialectCode)

	guid := body[8:24]
	if !isAllZero(guid) {
		serverGUID = formatWindowsGUID(guid)
	}
	return dialect, serverGUID, nil
}

func parseSessionSetupResponse(pkt []byte) (sessionID uint64, status uint32, secBuf []byte, err error) {
	if len(pkt) < smb2HeaderSize+8 || !bytes.Equal(pkt[0:4], smb2Magic) {
		return 0, 0, nil, fmt.Errorf("invalid smb2 session setup response")
	}
	status = binary.LittleEndian.Uint32(pkt[8:12])
	sessionID = binary.LittleEndian.Uint64(pkt[40:48])

	body := pkt[smb2HeaderSize:]
	secOffset := int(binary.LittleEndian.Uint16(body[4:6]))
	secLen := int(binary.LittleEndian.Uint16(body[6:8]))
	if secLen > 0 && secOffset >= smb2HeaderSize && secOffset+secLen <= len(pkt) {
		secBuf = pkt[secOffset : secOffset+secLen]
	}
	return sessionID, status, secBuf, nil
}

func extractNTLMSSP(secBuf []byte) []byte {
	idx := bytes.Index(secBuf, ntlmsspMagic)
	if idx < 0 {
		return nil
	}
	return secBuf[idx:]
}

type ntlmChallengeInfo struct {
	Hostname    string
	FQDN        string
	Domain      string
	DNSDomain   string
	OSName      string
	OSVersion   string
	BuildNumber string
}

func parseNTLMChallenge(msg []byte) ntlmChallengeInfo {
	var info ntlmChallengeInfo
	if len(msg) < 48 || !bytes.Equal(msg[0:8], ntlmsspMagic) {
		return info
	}
	msgType := binary.LittleEndian.Uint32(msg[8:12])
	if msgType != 2 {
		return info
	}

	flags := binary.LittleEndian.Uint32(msg[20:24])

	// Parse TargetInfo AV_PAIR list (offset 40..48)
	tiLen := int(binary.LittleEndian.Uint16(msg[40:42]))
	tiOffset := int(binary.LittleEndian.Uint32(msg[44:48]))
	if tiLen > 0 && tiOffset >= 48 && tiOffset+tiLen <= len(msg) {
		pos := tiOffset
		end := tiOffset + tiLen
		for pos+4 <= end {
			avID := binary.LittleEndian.Uint16(msg[pos : pos+2])
			avLen := int(binary.LittleEndian.Uint16(msg[pos+2 : pos+4]))
			pos += 4
			if avID == avIDEndOfList {
				break
			}
			if pos+avLen > end {
				break
			}
			val := decodeUTF16LE(msg[pos : pos+avLen])
			pos += avLen

			switch avID {
			case avIDNbComputerName:
				if info.Hostname == "" {
					info.Hostname = strings.TrimSpace(val)
				}
			case avIDNbDomainName:
				if info.Domain == "" {
					info.Domain = strings.TrimSpace(val)
				}
			case avIDDnsComputerName:
				if info.FQDN == "" {
					info.FQDN = strings.TrimSpace(val)
				}
			case avIDDnsDomainName:
				if info.DNSDomain == "" {
					info.DNSDomain = strings.TrimSpace(val)
				}
			}
		}
	}

	// Parse OS Version structure (offset 48..56) if present
	if flags&ntlmFlagNegotiateVersion != 0 && len(msg) >= 56 {
		major := msg[48]
		minor := msg[49]
		build := binary.LittleEndian.Uint16(msg[50:52])
		if major > 0 {
			info.BuildNumber = strconv.Itoa(int(build))
			info.OSVersion = fmt.Sprintf("%d.%d.%d", major, minor, build)
			info.OSName = mapWindowsVersion(major, minor, build)
		}
	}

	return info
}

func mapWindowsVersion(major, minor uint8, build uint16) string {
	switch {
	case major == 10 && minor == 0:
		switch {
		case build >= 26100:
			return "Windows 11 / Server 2025"
		case build >= 22000:
			return "Windows 11"
		case build >= 20348:
			return "Windows Server 2022"
		case build >= 17763 && build < 18362:
			return "Windows 10 / Server 2019"
		case build >= 14393 && build < 15063:
			return "Windows 10 / Server 2016"
		default:
			return "Windows 10"
		}
	case major == 6 && minor == 3:
		return "Windows 8.1 / Server 2012 R2"
	case major == 6 && minor == 2:
		return "Windows 8 / Server 2012"
	case major == 6 && minor == 1:
		return "Windows 7 / Server 2008 R2"
	case major == 6 && minor == 0:
		return "Windows Vista / Server 2008"
	default:
		return fmt.Sprintf("Windows %d.%d", major, minor)
	}
}

func formatSMBDialect(code uint16) string {
	switch code {
	case 0x0202:
		return "SMB 2.0.2"
	case 0x0210:
		return "SMB 2.1"
	case 0x0300:
		return "SMB 3.0"
	case 0x0302:
		return "SMB 3.0.2"
	case 0x0311:
		return "SMB 3.1.1"
	default:
		return fmt.Sprintf("0x%04x", code)
	}
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u16))
}

func formatWindowsGUID(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
