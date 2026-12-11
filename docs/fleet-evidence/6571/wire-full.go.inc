func benchWriteChild(path string, cluster fleet.ClusterResult) {
	if err := writeFleetReport(path, &fleet.FleetReport{Clusters: []fleet.ClusterResult{cluster}}); err != nil {
		panic(err)
	}
}
func benchReadChild(path, context string) error {
	cluster, err := readChildCluster(path, context)
	if err == nil && (!cluster.Scanned() || cluster.Attempts != 1) {
		return fmt.Errorf("wrong full child result for %q", context)
	}
	return err
}
