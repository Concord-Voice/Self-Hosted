package entitlements

// SetServerTierGenerationForTest swaps the Invalidate generation source and
// returns a func that restores it.
func SetServerTierGenerationForTest(f func() (string, error)) (restore func()) {
	prev := newServerTierGeneration
	newServerTierGeneration = f
	return func() { newServerTierGeneration = prev }
}
