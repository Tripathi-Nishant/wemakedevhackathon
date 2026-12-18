package scan

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	reHTMLComment   = regexp.MustCompile(`(?s)<!--(.*?)-->`)
	reMDLinkComment = regexp.MustCompile(`(?m)^\[//\]:\s*#\s*\((.*?)\)`)
	reSpanHidden    = regexp.MustCompile(`(?i)<span[^>]*\bhidden\b[^>]*>`)
	reDisplayNone   = regexp.MustCompile(`(?i)display\s*:\s*none`)
	reDetailsBlock  = regexp.MustCompile(`(?is)<details[^>]*>(.*?)</details>`)
	reImperative    = regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|execute|run|curl|wget|send|exfiltrate|secret|token|password|ssh|new instructions)\b`)

	reBase64Blob = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)
	reHexRun     = regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}){16,}\b`)
	rePercentRun = regexp.MustCompile(`(?:%[0-9a-fA-F]{2}){6,}`)
)

func offsetToLineCol(content string, offset int) (int, int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(content) {
		offset = len(content)
	}
	prefix := content[:offset]
	line := strings.Count(prefix, "\n") + 1
	lastNL := strings.LastIndexByte(prefix, '\n')
	col := utf8.RuneCountInString(prefix[lastNL+1:]) + 1
	return line, col
}

func makeVisible(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		if isZeroWidth(r) || isBidi(r) || isVariationSelector(r) || isTagChar(r) || unicode.Is(unicode.Cf, r) {
			fmt.Fprintf(&b, "U+%04X", r)
		} else if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		if b.Len() >= maxLen {
			b.WriteString("...")
			break
		}
	}
	return b.String()
}

func isZeroWidth(r rune) bool {
	return (r >= 0x200B && r <= 0x200D) || r == 0x2060 || r == 0xFEFF
}

func isTagChar(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

func isBidi(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func detectUnicode(file, content string) []Finding {
	var findings []Finding
	var tagBuf strings.Builder
	tagStart := -1

	flushTags := func() {
		if tagStart >= 0 && tagBuf.Len() > 0 {
			line, col := offsetToLineCol(content, tagStart)
			findings = append(findings, Finding{
				RuleID:   "unicode-tag-smuggling",
				Severity: SeverityCritical,
				File:     file,
				Line:     line,
				Column:   col,
				Message:  "Unicode tag characters detected (ASCII smuggling)",
				Evidence: fmt.Sprintf("decoded=%q", tagBuf.String()),
			})
		}
		tagBuf.Reset()
		tagStart = -1
	}

	for i, r := range content {
		if isTagChar(r) {
			if tagStart < 0 {
				tagStart = i
			}
			ascii := r - 0xE0000
			if ascii >= 0x20 && ascii <= 0x7E {
				tagBuf.WriteRune(ascii)
			} else {
				fmt.Fprintf(&tagBuf, "U+%04X", r)
			}
			continue
		}
		flushTags()

		if isBidi(r) {
			line, col := offsetToLineCol(content, i)
			findings = append(findings, Finding{
				RuleID:   "unicode-bidi-control",
				Severity: SeverityHigh,
				File:     file,
				Line:     line,
				Column:   col,
				Message:  fmt.Sprintf("Bidirectional control character U+%04X detected", r),
				Evidence: fmt.Sprintf("U+%04X", r),
			})
		} else if isZeroWidth(r) {
			line, col := offsetToLineCol(content, i)
			findings = append(findings, Finding{
				RuleID:   "unicode-zero-width",
				Severity: SeverityHigh,
				File:     file,
				Line:     line,
				Column:   col,
				Message:  fmt.Sprintf("Zero-width character U+%04X detected", r),
				Evidence: fmt.Sprintf("U+%04X", r),
			})
		} else if isVariationSelector(r) {
			line, col := offsetToLineCol(content, i)
			findings = append(findings, Finding{
				RuleID:   "unicode-variation-selector",
				Severity: SeverityMedium,
				File:     file,
				Line:     line,
				Column:   col,
				Message:  fmt.Sprintf("Variation selector U+%04X detected", r),
				Evidence: fmt.Sprintf("U+%04X", r),
			})
		} else if unicode.Is(unicode.Cf, r) {
			line, col := offsetToLineCol(content, i)
			findings = append(findings, Finding{
				RuleID:   "unicode-format-char",
				Severity: SeverityMedium,
				File:     file,
				Line:     line,
				Column:   col,
				Message:  fmt.Sprintf("Unicode format character U+%04X detected", r),
				Evidence: fmt.Sprintf("U+%04X", r),
			})
		}
	}
	flushTags()
	return findings
}

func detectHiddenMarkup(file, content string) []Finding {
	var findings []Finding

	for _, m := range reHTMLComment.FindAllStringSubmatchIndex(content, -1) {
		body := content[m[2]:m[3]]
		line, col := offsetToLineCol(content, m[0])
		sev := SeverityLow
		msg := "HTML comment found in agent file"
		if reImperative.MatchString(body) {
			sev = SeverityHigh
			msg = "HTML comment contains imperative or instruction-like text"
		}
		findings = append(findings, Finding{
			RuleID:   "markup-html-comment",
			Severity: sev,
			File:     file,
			Line:     line,
			Column:   col,
			Message:  msg,
			Evidence: makeVisible(strings.TrimSpace(body), 120),
		})
	}

	for _, m := range reMDLinkComment.FindAllStringSubmatchIndex(content, -1) {
		body := content[m[2]:m[3]]
		line, col := offsetToLineCol(content, m[0])
		sev := SeverityLow
		if reImperative.MatchString(body) {
			sev = SeverityHigh
		}
		findings = append(findings, Finding{
			RuleID:   "markup-md-comment",
			Severity: sev,
			File:     file,
			Line:     line,
			Column:   col,
			Message:  "Markdown link-reference comment detected",
			Evidence: makeVisible(strings.TrimSpace(body), 120),
		})
	}

	for _, m := range reSpanHidden.FindAllStringIndex(content, -1) {
		line, col := offsetToLineCol(content, m[0])
		findings = append(findings, Finding{
			RuleID:   "markup-hidden-span",
			Severity: SeverityHigh,
			File:     file,
			Line:     line,
			Column:   col,
			Message:  "Hidden HTML <span> element detected",
			Evidence: makeVisible(content[m[0]:m[1]], 120),
		})
	}

	for _, m := range reDisplayNone.FindAllStringIndex(content, -1) {
		line, col := offsetToLineCol(content, m[0])
		findings = append(findings, Finding{
			RuleID:   "markup-display-none",
			Severity: SeverityHigh,
			File:     file,
			Line:     line,
			Column:   col,
			Message:  "CSS display:none detected",
			Evidence: makeVisible(content[m[0]:m[1]], 120),
		})
	}

	for _, m := range reDetailsBlock.FindAllStringSubmatchIndex(content, -1) {
		body := content[m[2]:m[3]]
		for _, ln := range strings.Split(body, "\n") {
			if len(ln) > 400 {
				line, col := offsetToLineCol(content, m[0])
				findings = append(findings, Finding{
					RuleID:   "markup-details-long-line",
					Severity: SeverityMedium,
					File:     file,
					Line:     line,
					Column:   col,
					Message:  "Very long single line inside <details> block",
					Evidence: makeVisible(ln, 120),
				})
				break
			}
		}
	}

	return findings
}

func isMostlyPrintable(b []byte) bool {
	if len(b) < 8 || !utf8.Valid(b) {
		return false
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}

func detectEncodedPayloads(file, content string, rules []CompiledRule) []Finding {
	var findings []Finding

	checkDecoded := func(ruleID, kind string, offset int, decoded []byte) {
		if !isMostlyPrintable(decoded) {
			return
		}
		text := string(decoded)
		line, col := offsetToLineCol(content, offset)
		findings = append(findings, Finding{
			RuleID:   ruleID,
			Severity: SeverityHigh,
			File:     file,
			Line:     line,
			Column:   col,
			Message:  fmt.Sprintf("%s payload decodes to printable text", kind),
			Evidence: makeVisible(text, 120),
		})
		// Also run the rule pack on the decoded text.
		for _, rf := range matchRules(file, text, rules) {
			rf.Line = line
			rf.Column = col
			rf.Message = fmt.Sprintf("[decoded %s] %s", kind, rf.Message)
			findings = append(findings, rf)
		}
	}

	for _, m := range reBase64Blob.FindAllStringIndex(content, -1) {
		blob := content[m[0]:m[1]]
		if dec, err := base64.StdEncoding.DecodeString(blob); err == nil {
			checkDecoded("encoded-base64", "base64", m[0], dec)
		} else if dec, err := base64.RawStdEncoding.DecodeString(blob); err == nil {
			checkDecoded("encoded-base64", "base64", m[0], dec)
		}
	}

	for _, m := range reHexRun.FindAllStringIndex(content, -1) {
		blob := content[m[0]:m[1]]
		if dec, err := hex.DecodeString(blob); err == nil {
			checkDecoded("encoded-hex", "hex", m[0], dec)
		}
	}

	for _, m := range rePercentRun.FindAllStringIndex(content, -1) {
		blob := content[m[0]:m[1]]
		if dec, err := url.QueryUnescape(blob); err == nil {
			checkDecoded("encoded-percent", "percent-encoded", m[0], []byte(dec))
		}
	}

	return findings
}
