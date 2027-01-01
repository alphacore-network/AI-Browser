package ipacceptance

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"image/png"
)

const (
	maxArtifactBytes = 1 << 20
	// maxArtifactBase64 is the longest encoding that always decodes within
	// maxArtifactBytes. MAX_SCREENSHOT_BASE64_LEN in browser_facts.py must match.
	maxArtifactBase64 = maxArtifactBytes / 3 * 4
)

type Artifact struct {
	Name string `json:"name"`
	PNG  string `json:"png"`
}

func (a Artifact) Decode() ([]byte, string, error) {
	if !isAllowedArtifactName(a.Name) {
		return nil, "", ErrInvalid
	}
	if len(a.PNG) > maxArtifactBase64 {
		return nil, "", ErrInvalid
	}
	b, err := base64.StdEncoding.DecodeString(a.PNG)
	if err != nil || len(b) > maxArtifactBytes {
		return nil, "", ErrInvalid
	}
	c, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil || c.Width <= 0 || c.Height <= 0 || c.Width > 2000 || c.Height > 2000 {
		return nil, "", ErrInvalid
	}
	hash := sha256.Sum256(b)
	return b, hex.EncodeToString(hash[:]), nil
}
