package ipacceptance

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

const maxSubprocessStderrBytes = 4 * 1024

var (
	urlUserInfoPattern = regexp.MustCompile(`://[^/\s@]+@`)
	bearerTokenPattern = regexp.MustCompile(`(?i)\bbearer\s+\S+`)
)

// boundedStderrBuffer captures at most limit bytes of subprocess stderr without
// ever returning a short-write error that could disrupt a healthy child process.
type boundedStderrBuffer struct {
	buf   bytes.Buffer
	limit int
}

func newBoundedStderrBuffer() *boundedStderrBuffer {
	return &boundedStderrBuffer{limit: maxSubprocessStderrBytes}
}

func (b *boundedStderrBuffer) Write(p []byte) (int, error) {
	total := len(p)
	if b == nil || b.limit <= 0 || b.buf.Len() >= b.limit {
		return total, nil
	}
	rem := b.limit - b.buf.Len()
	if len(p) > rem {
		p = p[:rem]
	}
	_, _ = b.buf.Write(p)
	return total, nil
}

func (b *boundedStderrBuffer) String() string {
	if b == nil {
		return ""
	}
	return b.buf.String()
}

// usePrivateTempDir gives one browser subprocess its own temporary directory. The
// browser library leaves its profile there (about 70 MB a run), so remove the
// directory once the process has ended, however it ended.
func usePrivateTempDir(cmd *exec.Cmd) (remove func()) {
	dir, err := os.MkdirTemp("", "ipg-") // short: Chrome puts a socket path below it
	if err != nil {
		log.Printf("browser temporary directory not created, using the shared one: %v", err)
		return func() {}
	}
	cmd.Env = append(cmd.Env, "TMPDIR="+dir)
	return func() {
		if err := os.RemoveAll(dir); err != nil {
			log.Printf("browser temporary directory not removed: %v", err)
		}
	}
}

func sanitizeSubprocessStderr(raw string, secrets ...string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	s := strings.ToValidUTF8(raw, "")
	s = urlUserInfoPattern.ReplaceAllString(s, "://[redacted]@")
	s = bearerTokenPattern.ReplaceAllString(s, "Bearer [redacted]")
	if collectorExitIP := strings.TrimSpace(os.Getenv("IP_ACCEPTANCE_REPUTATION_EXIT_IP")); collectorExitIP != "" {
		s = strings.ReplaceAll(s, collectorExitIP, "[redacted]")
	}
	for _, secret := range secrets {
		secret = strings.TrimSpace(secret)
		if len(secret) >= 4 {
			s = strings.ReplaceAll(s, secret, "[redacted]")
		}
	}
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' || r == 0 {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateAttr(s, maxSubprocessStderrBytes)
}

func logSubprocessStderr(prefix, reason, rawStderr string, secrets ...string) {
	cleaned := sanitizeSubprocessStderr(rawStderr, secrets...)
	if cleaned == "" {
		return
	}
	log.Printf("%s subprocess failed (%s): %s", prefix, reason, cleaned)
}

// Both browser subprocess families expose the same controlled causes. Neither
// stderr nor arbitrary process errors belong in stored diagnostic evidence.
func browserProcessFailure(ctx context.Context, err error, prefix string) string {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return prefix + "_timeout"
	case errors.Is(ctx.Err(), context.Canceled):
		return prefix + "_cancelled"
	case errors.Is(err, exec.ErrNotFound), errors.Is(err, os.ErrNotExist):
		return prefix + "_start_failed"
	default:
		return prefix + "_process_failed"
	}
}

func browserResultFailure(result BrowserResult, reason string) BrowserResult {
	for i := range result.Checks {
		result.Checks[i].Reason = reason
	}
	return result
}
