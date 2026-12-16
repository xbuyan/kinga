package main

import (
	"fmt"
	"strings"
)

// guardianName returns the label of the idx-th guardian (0-based): A to
// Z, then plain numbers for the unusual set with more than 26 guardians.
func guardianName(idx int) string {
	if idx < 26 {
		return string(rune('A' + idx))
	}
	return fmt.Sprintf("%d", idx+1)
}

// guardianRange names count guardians starting at the 0-based offset.
func guardianRange(offset, count int) string {
	if count == 1 {
		return "Guardian " + guardianName(offset)
	}
	return fmt.Sprintf("Guardians %s to %s", guardianName(offset), guardianName(offset+count-1))
}

// shareLabels returns the n captions of a printed share set. Share 1 is
// the owner's; shares 2 to n go to guardians, who are named from the
// given 0-based offset so a passphrase set continues after the wallet's.
func shareLabels(noun string, guardianOffset, n int) []string {
	labels := make([]string, n)
	labels[0] = noun + " 1 - KEEP THIS YOURSELF. Do not distribute it."
	for i := 1; i < n; i++ {
		labels[i] = fmt.Sprintf("%s %d - give to Guardian %s:", noun, i+1, guardianName(guardianOffset+i-1))
	}
	return labels
}

// trustLines says in plain words what a k-of-n split protects against
// and what it risks. The owner keeps share 1, so the guardians hold n-1
// shares between them.
func trustLines(k, n int) []string {
	lines := []string{
		fmt.Sprintf("Any %d of these %d shares recover your wallet. Fewer than %d reveal nothing.", k, n, k),
	}
	if k == n {
		lines = append(lines,
			"Trust: the guardians alone cannot rebuild the wallet; it needs your share too.",
			fmt.Sprintf("WARNING: recovery needs ALL %d shares, so losing even one share makes recovery impossible.", n))
		return lines
	}
	if k == n-1 {
		lines = append(lines, fmt.Sprintf("Trust: your %d guardians, together, can rebuild the wallet without you.", n-1))
	} else {
		lines = append(lines, fmt.Sprintf("Trust: any %d of your %d guardians, together, can rebuild the wallet without you.", k, n-1))
	}
	lines = append(lines, fmt.Sprintf("Loss: recovery still works if no more than %d of the %d shares are lost.", n-k, n))
	return lines
}

func joinLines(lines []string) string { return strings.Join(lines, "\n") }
