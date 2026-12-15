package worker

import "sort"

func buildCommittedTxRanges(committed map[transactionKey]struct{}) map[int][]TxInterval {
	if len(committed) == 0 {
		return nil
	}
	indexesByCreator := make(map[int][]int)
	for key := range committed {
		indexesByCreator[key.ID] = append(indexesByCreator[key.ID], key.Index)
	}
	ranges := make(map[int][]TxInterval, len(indexesByCreator))
	for creatorID, indexes := range indexesByCreator {
		sort.Ints(indexes)
		creatorRanges := make([]TxInterval, 0, len(indexes))
		start := indexes[0]
		prev := indexes[0]
		for _, idx := range indexes[1:] {
			if idx == prev+1 {
				prev = idx
				continue
			}
			creatorRanges = append(creatorRanges, TxInterval{Start: start, End: prev + 1})
			start = idx
			prev = idx
		}
		creatorRanges = append(creatorRanges, TxInterval{Start: start, End: prev + 1})
		ranges[creatorID] = creatorRanges
	}
	return ranges
}
