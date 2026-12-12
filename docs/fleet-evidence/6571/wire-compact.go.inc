func benchWriteChild(path string, cluster fleet.ClusterResult) {
	if err := writeFleetJSON(path, fleetChildStatus{cluster.Context, cluster.Status, cluster.Attempts}); err != nil {
		panic(err)
	}
}
func benchReadChild(path, context string) error {
	outcome, err := readFleetChildOutcome(path, context, true)
	if err == nil && (!outcome.scanned || outcome.attempts != 1) {
		return fmt.Errorf("wrong compact child result for %q", context)
	}
	return err
}
