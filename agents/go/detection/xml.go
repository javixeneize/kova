package detection

import (
	"bytes"
	"encoding/binary"
	"regexp"
	"strings"
	"unicode/utf16"
)

var (
	xmlExternalRE = regexp.MustCompile(
		`(?i)<!ENTITY\s+(?:%\s*)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\b|<!DOCTYPE\s+[^\s>\[]+\s+(?:SYSTEM|PUBLIC)\b`,
	)
	xmlPrologRE = regexp.MustCompile(`(?i)^\s*<\?xml\b[^?]*\?>\s*`)
)

// XMLExternalEntities reports whether document declares an external entity or external DTD.
func XMLExternalEntities(text string) bool {
	return xmlExternalRE.MatchString(text)
}

// StripXMLProlog removes leading BOM/whitespace and any <?xml ...?> declaration.
func StripXMLProlog(text string) string {
	cleaned := strings.TrimLeft(text, "\ufeff \t\r\n")
	if loc := xmlPrologRE.FindStringIndex(cleaned); loc != nil && loc[0] == 0 {
		cleaned = cleaned[loc[1]:]
	}
	return strings.TrimLeft(cleaned, " \t\r\n")
}

// DecodeXMLBytes decodes UTF-8 or UTF-16 (with/without BOM) XML bytes into a Go string.
func DecodeXMLBytes(raw []byte) string {
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		return string(raw[3:])
	}
	if bytes.HasPrefix(raw, []byte{0xFE, 0xFF}) {
		return decodeUTF16(raw[2:], binary.BigEndian)
	}
	if bytes.HasPrefix(raw, []byte{0xFF, 0xFE}) {
		return decodeUTF16(raw[2:], binary.LittleEndian)
	}
	if len(raw) >= 4 {
		if raw[0] == 0 && raw[1] == '<' && raw[2] == 0 {
			return decodeUTF16(raw, binary.BigEndian)
		}
		if raw[0] == '<' && raw[1] == 0 && raw[3] == 0 {
			return decodeUTF16(raw, binary.LittleEndian)
		}
	}
	return string(raw)
}

func decodeUTF16(raw []byte, order binary.ByteOrder) string {
	n := len(raw) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = order.Uint16(raw[2*i : 2*i+2])
	}
	return string(utf16.Decode(u16))
}
