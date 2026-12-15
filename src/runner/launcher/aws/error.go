package aws

import (
	"errors"
	"log"
	"strings"
)

var (
	ErrAlreadyExists = errors.New("resource already exists")
	ErrNotFound      = errors.New("resource not found")
	ErrThrottled     = errors.New("aws throttling")
	ErrPermission    = errors.New("permission denied")
	ErrRetryable     = errors.New("retryable aws error")
)

func classifyAWSError(execErr error, stderr string) error {
	switch {
	case strings.Contains(stderr, "already attached"):
		return ErrAlreadyExists
	case strings.Contains(stderr, "conflicts with another subnet"):
		return ErrAlreadyExists
	default:
		log.Println("cannot classify aws error:", stderr)
		return execErr
	}
}

func isRetryable(err error) bool {
	return errors.Is(err, ErrThrottled) ||
		strings.Contains(err.Error(), "timeout") ||
		strings.Contains(err.Error(), "context deadline")
}
