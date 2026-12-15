package algorithm

type addable interface {
	int | int64 | uint | uint64 | float32 | float64
}

func Sum[T addable](slice []T) T {
	var sum T
	for _, v := range slice {
		sum += v
	}
	return sum
}

func SumFunc[S ~[]T, T any](slice S, add func(T, T) T) T {
	if len(slice) == 0 {
		var zero T
		return zero
	}
	sum := slice[0]
	for _, v := range slice[1:] {
		sum = add(sum, v)
	}
	return sum
}

func Average[T addable](slice []T) float64 {
	if len(slice) == 0 {
		return 0
	}
	return float64(Sum(slice)) / float64(len(slice))
}

func CreateSliceFunc[Si ~[]Ti, Ti any, To any](slice Si, create func(Ti) To) []To {
	newSlice := make([]To, len(slice))
	for i, v := range slice {
		newSlice[i] = create(v)
	}
	return newSlice
}
