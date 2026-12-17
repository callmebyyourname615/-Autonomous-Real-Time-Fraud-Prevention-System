package detection

import (
	"math/big"
	"math/rand/v2"
	"testing"

	"lmps-secure/packages/contracts"
)

func TestAmountRoundingCannotCrossTheBlockThreshold(t *testing.T) {
	row := contracts.Observation{Transfer: contracts.Transfer{Amount: 1999999999999999999},
		Median: 300000000000000000, Attempts: 4}
	got := Assess(row)
	if got.AmountPoints != 39 || got.Score != 79 || got.Action != "MONITOR" {
		t.Fatalf("integer boundary rounded into a different action: points=%d score=%d action=%s", got.AmountPoints, got.Score, got.Action)
	}
	row.Amount++
	got = Assess(row)
	if got.AmountPoints != 40 || got.Score != 80 || got.Action != "BLOCK" {
		t.Fatal("exact threshold was not retained")
	}
}

func TestAmountPointsMatchBigIntegerReference(t *testing.T) {
	const maximum = int64(1<<63 - 1)
	pairs := [][2]int64{{1, 1}, {1, maximum}, {maximum, 1}, {maximum - 1, maximum},
		{maximum, maximum}, {9, 1}, {10, 1}, {11, 1}, {maximum, maximum / 10}}
	random := rand.New(rand.NewPCG(17, 2026))
	for i := 0; i < 5000; i++ {
		pairs = append(pairs, [2]int64{random.Int64N(maximum) + 1, random.Int64N(maximum) + 1})
	}
	for _, pair := range pairs {
		amount, median := pair[0], pair[1]
		expected := new(big.Int).Mul(big.NewInt(amount), big.NewInt(6))
		expected.Quo(expected, big.NewInt(median))
		if expected.Cmp(big.NewInt(60)) > 0 {
			expected.SetInt64(60)
		}
		got := Assess(contracts.Observation{Transfer: contracts.Transfer{Amount: amount}, Median: median, Attempts: 1})
		if got.AmountPoints != int(expected.Int64()) || got.Score < 0 || got.Score > 100 {
			t.Fatalf("amount=%d median=%d got=%d want=%s", amount, median, got.AmountPoints, expected)
		}
	}
}
