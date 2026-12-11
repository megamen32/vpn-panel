package main

import "testing"

func TestChoose(t *testing.T) {
	for _, c := range []struct {
		states        []int
		current, want int
	}{
		{[]int{-1, 1, 1}, 0, 1}, {[]int{0, 1, 1}, 0, 0}, {[]int{1, 1, 1}, 2, 0}, {[]int{-1, -1, -1}, 1, 1},
	} {
		if got := choose(c.states, c.current); got != c.want {
			t.Fatal(got, c)
		}
	}
}
