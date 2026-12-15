package aws

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"
)

type ExecResult struct {
	Stdout []byte
	Stderr []byte
}

type RetryPolicy struct {
	MaxRetries int
	Interval   time.Duration
}

var DefaultRetry = RetryPolicy{
	MaxRetries: 3,
	Interval:   2 * time.Second,
}

func RunAWS(
	ctx context.Context,
	retry RetryPolicy,
	args ...string,
) (*ExecResult, error) {

	var lastErr error

	for i := 0; i <= retry.MaxRetries; i++ {
		if i > 0 {
			time.Sleep(retry.Interval)
		}

		cmd := exec.CommandContext(ctx, "aws", args...)
		cmd.Env = append(os.Environ(),
			"AWS_RETRY_MODE=standard",
			"AWS_MAX_ATTEMPTS=10",
		)

		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr

		err := cmd.Run()
		if err == nil {
			return &ExecResult{
				Stdout: stdout.Bytes(),
				Stderr: stderr.Bytes(),
			}, nil
		}

		lastErr = classifyAWSError(err, stderr.String())

		if !isRetryable(lastErr) {
			return nil, lastErr
		}
	}

	return nil, fmt.Errorf("aws command failed after retries: %w", lastErr)
}
