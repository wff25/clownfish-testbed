package thressign

import "fmt"

// Threshold is shared by key generation, startup checks and certificate recovery.
func Threshold(n, f int) (int, error) {
	if n < 1 || f < 0 || f > (n-1)/3 {
		return 0, fmt.Errorf("invalid committee N=%d F=%d", n, f)
	}
	return n - f, nil
}

func ValidThreshold(n, f, actual int) bool {
	t, err := Threshold(n, f)
	return err == nil && actual == t
}
