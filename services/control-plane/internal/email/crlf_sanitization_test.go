package email

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/logger"
	"github.com/stretchr/testify/require"
)

func TestCanonicalizeCRLF(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "plain", in: "hello", want: "hello"},
		{name: "bare lf", in: "a\nb\nc", want: "a\r\nb\r\nc"},
		{name: "bare cr", in: "a\rb\rc", want: "a\r\nb\r\nc"},
		{name: "already crlf", in: "a\r\nb\r\nc", want: "a\r\nb\r\nc"},
		{name: "mixed line endings", in: "a\r\nb\rc\nd\n\re", want: "a\r\nb\r\nc\r\nd\r\n\r\ne"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, canonicalizeCRLF(tc.in))
		})
	}
}

func TestStripControlChars(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "empty", in: "", want: ""},
		{name: "clean text", in: "Concord Server Café 🚀", want: "Concord Server Café 🚀"},
		{name: "crlf stripped", in: "Evil\r\nBcc: attacker@example.com", want: "EvilBcc: attacker@example.com"},
		{name: "nul tab del stripped", in: "a\x00b\tc\x7fd", want: "abcd"},
		{name: "c1 control u0085 stripped", in: "a\u0085b", want: "ab"},
		{name: "unicode line separators stripped", in: "a\u2028b\u2029c", want: "abc"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, stripControlChars(tc.in))
		})
	}
}

type rawSMTPCapture struct {
	mu           sync.Mutex
	wireData     [][]byte
	transactions atomic.Int64
}

func startRawWireSTARTTLSSMTP(t *testing.T) (string, *rawSMTPCapture) {
	t.Helper()
	tlsCfg := selfSignedTLS()
	ln, err := net.Listen("tcp", testHost+":0")
	require.NoError(t, err)
	capture := &rawSMTPCapture{}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleRawWireSMTPConn(conn, tlsCfg, capture)
		}
	}()
	return ln.Addr().String(), capture
}

func handleRawWireSMTPConn(conn net.Conn, tlsCfg *tls.Config, capture *rawSMTPCapture) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	write := func(s string) { _, _ = fmt.Fprintf(conn, "%s\r\n", s) }

	write("220 localhost ESMTP raw-wire")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		upper := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			write("250-localhost")
			write("250-STARTTLS")
			write("250-AUTH PLAIN LOGIN")
			write(smtpOK)
		case upper == "STARTTLS":
			write("220 Ready to start TLS")
			tlsConn := tls.Server(conn, tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			r = bufio.NewReader(conn)
			write = func(s string) { _, _ = fmt.Fprintf(conn, "%s\r\n", s) }
		case strings.HasPrefix(upper, "AUTH"):
			write("235 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			capture.transactions.Add(1)
			write(smtpOK)
		case strings.HasPrefix(upper, "RCPT TO:"):
			write(smtpOK)
		case upper == "DATA":
			write("354 Start mail input")
			var buf bytes.Buffer
			for {
				b, err := r.ReadByte()
				if err != nil {
					return
				}
				buf.WriteByte(b)
				if bytes.HasSuffix(buf.Bytes(), []byte("\r\n.\r\n")) {
					payload := bytes.TrimSuffix(buf.Bytes(), []byte("\r\n.\r\n"))
					capture.mu.Lock()
					capture.wireData = append(capture.wireData, append([]byte(nil), payload...))
					capture.mu.Unlock()
					break
				}
			}
			write(smtpOK)
		case upper == "QUIT":
			write("221 Bye")
			return
		default:
			write("500 Unrecognized command")
		}
	}
}

func assertNoBareCRorLF(t *testing.T, wire []byte) {
	t.Helper()
	require.NotEmpty(t, wire)
	for i := 0; i < len(wire); i++ {
		if wire[i] == '\r' {
			require.True(t, i+1 < len(wire) && wire[i+1] == '\n', "bare CR at byte %d", i)
		}
		if wire[i] == '\n' {
			require.True(t, i > 0 && wire[i-1] == '\r', "bare LF at byte %d", i)
		}
	}
}

func TestSendEmails_WireDataHasNoBareCRorLFAndSingleTransaction(t *testing.T) {
	const erasureURL = "concord://account-erasure/confirm/00000000-0000-4000-8000-000000000001/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	cases := []struct {
		name string
		send func(*Service) error
	}{
		{
			name: "SendVerificationCode",
			send: func(s *Service) error {
				return s.SendVerificationCode(testUserEmail, "123\r456\n789\r\nMAIL FROM:<x@y>")
			},
		},
		{
			name: "SendRecoveryCode",
			send: func(s *Service) error {
				return s.SendRecoveryCode(testUserEmail, "654\r321\n000\r\n.", 15)
			},
		},
		{
			name: "SendRecoveryKey",
			send: func(s *Service) error {
				return s.SendRecoveryKey(testUserEmail, "key\rpart1\npart2\r\n.", 15)
			},
		},
		{
			name: "SendAccountErasureConfirmation",
			send: func(s *Service) error {
				return s.SendAccountErasureConfirmation(testUserEmail, erasureURL)
			},
		},
		{
			name: "SendOwnershipTransferNotification",
			send: func(s *Service) error {
				return s.SendOwnershipTransferNotification(
					testOwnerEmail,
					"Server\r\nBcc: evil@example.com\rTitle\nLine",
					"newowner\r\nX-Test: 1",
					"tok\r1\n2\r\n.",
				)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, capture := startRawWireSTARTTLSSMTP(t)
			host, portStr, err := net.SplitHostPort(addr)
			require.NoError(t, err)
			port := 0
			_, err = fmt.Sscanf(portStr, "%d", &port)
			require.NoError(t, err)

			svc := &Service{
				host:      host,
				port:      port,
				username:  "testuser",
				password:  "testpass", //nolint:gosec // test credential
				from:      testFrom,
				log:       logger.New("test"),
				devMode:   false,
				tlsConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // test-only self-signed cert
			}

			require.NoError(t, tc.send(svc))
			require.Equal(t, int64(1), capture.transactions.Load(), "must execute exactly 1 SMTP transaction")
			capture.mu.Lock()
			dataCount := len(capture.wireData)
			var wire []byte
			if dataCount > 0 {
				wire = capture.wireData[0]
			}
			capture.mu.Unlock()
			require.Equal(t, 1, dataCount)
			assertNoBareCRorLF(t, wire)
		})
	}
}
