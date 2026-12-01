package credential

import "strings"

const invalidIfMatch = "invalid If-Match entity-tag list"

// matchFileETag uses RFC 9110 strong comparison. Acknowledgement requires a specific file
// version; an existence-only wildcard cannot distinguish reused operation IDs.
func matchFileETag(values []string, current string) error {
	value := strings.Trim(strings.Join(values, ","), " \t")
	if value == "" {
		return refused(errFilePreconditionRequired, "fetch the file and resend its ETag in If-Match")
	}
	if value == "*" {
		return refused(errFilePreconditionInvalid, "wildcard acknowledgements are unsupported; send the fetched file's ETag")
	}
	matched := false
	for value != "" {
		value = strings.TrimLeft(value, " \t,")
		if value == "" {
			break
		}
		weak := strings.HasPrefix(value, "W/")
		if weak {
			value = value[2:]
		}
		if !strings.HasPrefix(value, `"`) {
			return refused(errFilePreconditionInvalid, invalidIfMatch)
		}
		end := strings.IndexByte(value[1:], '"')
		if end < 0 {
			return refused(errFilePreconditionInvalid, invalidIfMatch)
		}
		tag := value[:end+2]
		for _, character := range []byte(tag[1 : len(tag)-1]) {
			if character < 0x21 || character == 0x7f {
				return refused(errFilePreconditionInvalid, "invalid If-Match entity-tag")
			}
		}
		matched = matched || (!weak && tag == current)
		value = strings.TrimLeft(value[len(tag):], " \t")
		if value != "" && value[0] != ',' {
			return refused(errFilePreconditionInvalid, invalidIfMatch)
		}
	}
	if !matched {
		return refused(errFilePreconditionFailed, "acknowledgement is for another file version")
	}
	return nil
}
