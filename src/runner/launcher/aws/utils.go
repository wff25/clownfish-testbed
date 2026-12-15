package aws

import (
	"encoding/base64"
	"fmt"
	"strings"
)

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func formatTags(tags map[string]string) string {
	var parts []string
	for k, v := range tags {
		parts = append(parts, fmt.Sprintf("{Key=%s,Value=%s}", k, v))
	}
	return strings.Join(parts, ",")
}
