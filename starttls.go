package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strings"
)

// startTLS speaks the plaintext upgrade dance for whichever protocol the
// target's port implies, so the caller can then wrap conn in a TLS client
// handshake. Dialect is inferred from the port since there's no separate
// -starttls-protocol flag; an unrecognized port is a clear error rather
// than a guess.
func startTLS(conn net.Conn, addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	switch port {
	case "25", "587":
		return startTLSSMTP(conn)
	case "143":
		return startTLSIMAP(conn)
	case "110":
		return startTLSPOP3(conn)
	case "21":
		return startTLSFTP(conn)
	case "389":
		return startTLSLDAP(conn)
	default:
		return fmt.Errorf("no known STARTTLS dialect for port %s (try SMTP/IMAP/POP3/FTP/LDAP ports)", port)
	}
}

func startTLSSMTP(conn net.Conn) error {
	r := bufio.NewReader(conn)
	if _, err := readSMTPMultiline(r); err != nil { // 220 greeting
		return err
	}
	fmt.Fprintf(conn, "EHLO sslcheck\r\n")
	if _, err := readSMTPMultiline(r); err != nil { // 250 capabilities
		return err
	}
	fmt.Fprintf(conn, "STARTTLS\r\n")
	code, err := readSMTPMultiline(r)
	if err != nil {
		return err
	}
	if code != 220 {
		return fmt.Errorf("STARTTLS not accepted, code %d", code)
	}
	return nil
}

// readSMTPMultiline reads a full SMTP response ("250-x\r\n...250 y\r\n") and
// returns its status code.
func readSMTPMultiline(r *bufio.Reader) (int, error) {
	var code int
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return 0, err
		}
		if len(line) < 4 {
			return 0, fmt.Errorf("malformed SMTP response: %q", line)
		}
		fmt.Sscanf(line[:3], "%d", &code)
		if line[3] == ' ' { // '-' means more lines follow
			break
		}
	}
	if code/100 != 2 {
		return code, fmt.Errorf("SMTP error, code %d", code)
	}
	return code, nil
}

func startTLSIMAP(conn net.Conn) error {
	r := bufio.NewReader(conn)
	if _, err := r.ReadString('\n'); err != nil { // "* OK ..." greeting
		return err
	}
	fmt.Fprintf(conn, "a1 STARTTLS\r\n")
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "a1 OK") {
		return fmt.Errorf("STARTTLS not accepted: %s", strings.TrimSpace(line))
	}
	return nil
}

func startTLSPOP3(conn net.Conn) error {
	r := bufio.NewReader(conn)
	if _, err := r.ReadString('\n'); err != nil { // "+OK ..." greeting
		return err
	}
	fmt.Fprintf(conn, "STLS\r\n")
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "+OK") {
		return fmt.Errorf("STLS not accepted: %s", strings.TrimSpace(line))
	}
	return nil
}

func startTLSFTP(conn net.Conn) error {
	r := bufio.NewReader(conn)
	if _, err := r.ReadString('\n'); err != nil { // "220 ..." greeting
		return err
	}
	fmt.Fprintf(conn, "AUTH TLS\r\n")
	line, err := r.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(line, "234") {
		return fmt.Errorf("AUTH TLS not accepted: %s", strings.TrimSpace(line))
	}
	return nil
}

// ldapStartTLSOID is the well-known LDAPOID for the StartTLS extended
// operation (RFC 4511 4.14.1). Unlike SMTP/IMAP/POP3/FTP, LDAP's protocol
// is BER-encoded, not line-based text.
const ldapStartTLSOID = "1.3.6.1.4.1.1466.20037"

func startTLSLDAP(conn net.Conn) error {
	if _, err := conn.Write(ldapStartTLSRequest()); err != nil {
		return err
	}

	tag, content, err := berTLV(bufio.NewReader(conn))
	if err != nil {
		return fmt.Errorf("reading LDAP response: %w", err)
	}
	if tag != 0x30 { // SEQUENCE (LDAPMessage)
		return fmt.Errorf("unexpected LDAP response tag 0x%x", tag)
	}

	body := bufio.NewReader(bytes.NewReader(content))
	if _, _, err := berTLV(body); err != nil { // messageID (INTEGER) - unused
		return fmt.Errorf("reading LDAP messageID: %w", err)
	}
	opTag, opContent, err := berTLV(body)
	if err != nil {
		return fmt.Errorf("reading LDAP extendedResponse: %w", err)
	}
	if opTag != 0x78 { // [APPLICATION 24] extendedResponse
		return fmt.Errorf("expected LDAP extendedResponse, got tag 0x%x (not an LDAP/StartTLS-capable server?)", opTag)
	}

	opBody := bufio.NewReader(bytes.NewReader(opContent))
	codeTag, codeContent, err := berTLV(opBody)
	if err != nil {
		return fmt.Errorf("reading LDAP resultCode: %w", err)
	}
	if codeTag != 0x0a { // ENUMERATED
		return fmt.Errorf("expected LDAP resultCode, got tag 0x%x", codeTag)
	}
	var resultCode int
	for _, b := range codeContent {
		resultCode = resultCode<<8 | int(b)
	}
	if resultCode != 0 {
		return fmt.Errorf("LDAP StartTLS refused, resultCode=%d%s", resultCode, ldapDiagnostic(opBody))
	}
	return nil
}

// ldapDiagnostic best-effort reads the matchedDN/diagnosticMessage OCTET
// STRINGs that may follow resultCode, purely to enrich the error message.
func ldapDiagnostic(r *bufio.Reader) string {
	var msgs []string
	for range 2 {
		tag, content, err := berTLV(r)
		if err != nil {
			break
		}
		if tag == 0x04 && len(content) > 0 {
			msgs = append(msgs, string(content))
		}
	}
	if len(msgs) == 0 {
		return ""
	}
	return ": " + strings.Join(msgs, " ")
}

// ldapStartTLSRequest builds the LDAPMessage bytes for a StartTLS
// extendedReq: SEQUENCE { messageID INTEGER, extendedReq [APPLICATION 23]
// SEQUENCE { requestName [0] LDAPOID } }.
func ldapStartTLSRequest() []byte {
	requestName := berEncode(0x80, []byte(ldapStartTLSOID))
	extendedReq := berEncode(0x77, requestName)
	messageID := berEncode(0x02, []byte{0x01})
	return berEncode(0x30, append(messageID, extendedReq...))
}

func berEncode(tag byte, content []byte) []byte {
	out := append([]byte{tag}, berLength(len(content))...)
	return append(out, content...)
}

func berLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n & 0xff)}, b...)
		n >>= 8
	}
	return append([]byte{byte(0x80 | len(b))}, b...)
}

// berTLV reads one BER tag-length-value element (single-byte tag only,
// which covers every tag used here). Length may be short or long form.
func berTLV(r *bufio.Reader) (tag byte, content []byte, err error) {
	tag, err = r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	first, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}
	length := int(first)
	if first&0x80 != 0 {
		n := int(first & 0x7f)
		if n == 0 || n > 4 {
			return 0, nil, fmt.Errorf("unsupported BER length encoding")
		}
		length = 0
		for range n {
			b, err := r.ReadByte()
			if err != nil {
				return 0, nil, err
			}
			length = length<<8 | int(b)
		}
	}
	content = make([]byte, length)
	if _, err := io.ReadFull(r, content); err != nil {
		return 0, nil, err
	}
	return tag, content, nil
}
