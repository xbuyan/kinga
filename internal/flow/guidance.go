package flow

import "fmt"

// GuardianName returns the label of the idx-th guardian (0-based): A to
// Z, then plain numbers for the unusual set with more than 26 guardians.
func GuardianName(idx int) string {
	if idx < 26 {
		return string(rune('A' + idx))
	}
	return fmt.Sprintf("%d", idx+1)
}

// GuardianRange names count guardians starting at the 0-based offset.
func GuardianRange(offset, count int) string {
	if count == 1 {
		return "Guardian " + GuardianName(offset)
	}
	return fmt.Sprintf("Guardians %s to %s", GuardianName(offset), GuardianName(offset+count-1))
}

// ShareLabels returns the n captions of a printed share set. Share 1 is
// the owner's; shares 2 to n go to guardians, who are named from the
// given 0-based offset so a passphrase set continues after the wallet's.
func ShareLabels(noun string, guardianOffset, n int) []string {
	labels := make([]string, n)
	labels[0] = noun + " 1 - KEEP THIS YOURSELF. Do not distribute it."
	for i := 1; i < n; i++ {
		labels[i] = fmt.Sprintf("%s %d - give to Guardian %s:", noun, i+1, GuardianName(guardianOffset+i-1))
	}
	return labels
}

// TrustLines says in plain words what a k-of-n split protects against
// and what it risks. The owner keeps share 1, so the guardians hold n-1
// shares between them.
func TrustLines(k, n int) []string {
	lines := []string{
		fmt.Sprintf("Any %d of these %d shares recover your wallet. Fewer than %d reveal nothing.", k, n, k),
	}
	if k == n {
		return append(lines,
			"Trust: the guardians alone cannot rebuild the wallet; it needs your share too.",
			fmt.Sprintf("WARNING: recovery needs ALL %d shares, so losing even one share makes recovery impossible.", n))
	}
	if k == n-1 {
		lines = append(lines, fmt.Sprintf("Trust: your %d guardians, together, can rebuild the wallet without you.", n-1))
	} else {
		lines = append(lines, fmt.Sprintf("Trust: any %d of your %d guardians, together, can rebuild the wallet without you.", k, n-1))
	}
	return append(lines, fmt.Sprintf("Loss: recovery still works if no more than %d of the %d shares are lost.", n-k, n))
}
