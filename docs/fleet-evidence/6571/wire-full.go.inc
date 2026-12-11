func benchWriteChild(path string, cluster fleet.ClusterResult) {
	writeFleetChildResult(path, []fleet.ClusterResult{cluster})
}
func benchReadChild(path, context string) error {
	cluster, err := readChildCluster(path, context)
	if err == nil && (!cluster.Scanned() || cluster.Attempts != 1) {
		return fmt.Errorf("wrong full child result for %q", context)
	}
	return err
}
