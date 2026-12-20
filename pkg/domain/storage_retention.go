package domain

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// StorageRetainedBucket narrows workload credentials for one managed bucket.
// The installation can enable regular publishing before it names a retirement
// workload.
type StorageRetainedBucket struct {
	TenantID           string                   `yaml:"tenantId"`
	ProviderBucketName string                   `yaml:"providerBucketName"`
	BucketUID          string                   `yaml:"bucketUid"`
	RetirementBinding  StorageRetirementBinding `yaml:"retirementBinding,omitempty"`
}

// StorageRetirementBinding pins both the existing binding lifetime and the
// verified workload identity that may retire data versions.
type StorageRetirementBinding struct {
	BindingName    string `yaml:"bindingName"`
	BindingUID     string `yaml:"bindingUid"`
	ClusterRef     string `yaml:"clusterRef"`
	Issuer         string `yaml:"issuer"`
	Namespace      string `yaml:"namespace"`
	ServiceAccount string `yaml:"serviceAccount"`
}

var storageLabelPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// ValidateStorageRetainedBuckets checks the exact installation-owned references.
func ValidateStorageRetainedBuckets(buckets []StorageRetainedBucket) error {
	const field = "storageSTS.retainedBuckets"
	if len(buckets) > 100 {
		return fmt.Errorf("%s supports at most 100 managed buckets", field)
	}
	names, uids := make(map[string]struct{}), make(map[string]struct{})
	for _, bucket := range buckets {
		if !storageLabelPattern.MatchString(bucket.TenantID) || !storageLabelPattern.MatchString(bucket.ProviderBucketName) ||
			!strings.HasPrefix(bucket.ProviderBucketName, "cf-") || !storageResourceUID(bucket.BucketUID) {
			return fmt.Errorf("%s requires an exact tenant, managed bucket name and bucket UID", field)
		}
		if _, exists := names[bucket.ProviderBucketName]; exists {
			return fmt.Errorf("%s contains a duplicate physical bucket name", field)
		}
		if _, exists := uids[bucket.BucketUID]; exists {
			return fmt.Errorf("%s contains a duplicate bucket UID", field)
		}
		names[bucket.ProviderBucketName] = struct{}{}
		uids[bucket.BucketUID] = struct{}{}

		binding := bucket.RetirementBinding
		if binding == (StorageRetirementBinding{}) {
			continue
		}
		if !storageLabelPattern.MatchString(binding.BindingName) || !storageResourceUID(binding.BindingUID) ||
			!storageLabelPattern.MatchString(binding.ClusterRef) || !storageLabelPattern.MatchString(binding.Namespace) ||
			!storageLabelPattern.MatchString(binding.ServiceAccount) || !storageWorkloadIssuer(binding.Issuer) {
			return fmt.Errorf("%s requires an exact retirement binding and verified workload identity", field)
		}
	}
	return nil
}

func storageResourceUID(raw string) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw
}

func storageWorkloadIssuer(raw string) bool {
	if len(raw) > 512 || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\r\n\t") {
		return false
	}
	issuer, err := url.Parse(raw)
	return err == nil && issuer.Scheme == "https" && issuer.Hostname() != "" &&
		issuer.User == nil && issuer.RawQuery == "" && !issuer.ForceQuery && issuer.Fragment == ""
}
