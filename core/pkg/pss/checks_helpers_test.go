package pss

import (
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
)

func TestIsAllowedSeccompProfileType(t *testing.T) {
	tests := []struct {
		name string
		typ  corev1.SeccompProfileType
		want bool
	}{
		{name: "RuntimeDefault allowed", typ: corev1.SeccompProfileTypeRuntimeDefault, want: true},
		{name: "Localhost allowed", typ: corev1.SeccompProfileTypeLocalhost, want: true},
		{name: "Unconfined rejected", typ: corev1.SeccompProfileTypeUnconfined, want: false},
		{name: "empty type rejected", typ: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isAllowedSeccompProfileType(tt.typ))
		})
	}
}

func TestIsAllowedAppArmorProfileType(t *testing.T) {
	tests := []struct {
		name string
		typ  corev1.AppArmorProfileType
		want bool
	}{
		{name: "RuntimeDefault allowed", typ: corev1.AppArmorProfileTypeRuntimeDefault, want: true},
		{name: "Localhost allowed", typ: corev1.AppArmorProfileTypeLocalhost, want: true},
		{name: "Unconfined rejected", typ: corev1.AppArmorProfileTypeUnconfined, want: false},
		{name: "empty type rejected", typ: "", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isAllowedAppArmorProfileType(tt.typ))
		})
	}
}

func TestIsAllowedLegacyAppArmorValue(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		want    bool
	}{
		{name: "empty value allowed", profile: "", want: true},
		{name: "runtime/default allowed", profile: corev1.DeprecatedAppArmorBetaProfileRuntimeDefault, want: true},
		{name: "localhost profile allowed", profile: corev1.DeprecatedAppArmorBetaProfileNamePrefix + "custom-profile", want: true},
		{name: "unconfined rejected", profile: "unconfined", want: false},
		{name: "arbitrary profile rejected", profile: "custom/profile", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isAllowedLegacyAppArmorValue(tt.profile))
		})
	}
}

func TestUsesUserNamespace(t *testing.T) {
	boolPtr := func(v bool) *bool { return &v }

	assert.False(t, usesUserNamespace(corev1.PodSpec{}))
	assert.False(t, usesUserNamespace(corev1.PodSpec{HostUsers: boolPtr(true)}))
	assert.True(t, usesUserNamespace(corev1.PodSpec{HostUsers: boolPtr(false)}))
}

func TestVolumeTypeName(t *testing.T) {
	tests := []struct {
		name string
		vol  corev1.Volume
		want string
	}{
		{name: "empty source defaults to emptyDir", vol: corev1.Volume{Name: "v"}, want: "emptyDir"},
		{name: "emptyDir", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}, want: "emptyDir"},
		{name: "hostPath", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/tmp"}}}, want: "hostPath"},
		{name: "secret", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "s"}}}, want: "secret"},
		{name: "configMap", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{}}}, want: "configMap"},
		{name: "projected", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{}}}, want: "projected"},
		{name: "downwardAPI", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{}}}, want: "downwardAPI"},
		{name: "persistentVolumeClaim", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "pvc"}}}, want: "persistentVolumeClaim"},
		{name: "csi", vol: corev1.Volume{VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "drv"}}}, want: "csi"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, volumeTypeName(tt.vol))
		})
	}
}

func TestEphemeralToContainer(t *testing.T) {
	priv := true
	ec := corev1.EphemeralContainer{
		EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name:            "debugger",
			Image:           "busybox:1.36",
			SecurityContext: &corev1.SecurityContext{Privileged: &priv},
		},
	}

	got := ephemeralToContainer(ec)
	assert.Equal(t, "debugger", got.Name)
	assert.Equal(t, "busybox:1.36", got.Image)
	assert.NotNil(t, got.SecurityContext)
	assert.Equal(t, &priv, got.SecurityContext.Privileged)
}
