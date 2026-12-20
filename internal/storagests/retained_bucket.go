package storagests

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	publishRetainedPolicy = "code-admin-object-publish-retained-v1"
	retireVersionsPolicy  = "code-admin-object-retire-versions-v1"
)

func (s *Signer) minIOPolicySubject(approval Approval) (string, string, error) {
	identity, role, decision := approval.Identity, approval.Role, approval.Decision
	policy := s.readOnlyPolicy
	if decision.Binding.Policy == ReadWriteAccess {
		policy = s.readWritePolicy
	}
	for _, retained := range s.retainedBuckets {
		if retained.ProviderBucketName != decision.Bucket.ProviderBucketName && retained.BucketUID != decision.Bucket.UID {
			continue
		}
		if retained.TenantID != role.TenantID || retained.ProviderBucketName != decision.Bucket.ProviderBucketName ||
			retained.BucketUID != decision.Bucket.UID ||
			identity.Subject != "system:serviceaccount:"+identity.Namespace+":"+identity.ServiceAccount {
			return "", "", fmt.Errorf("storage STS retained bucket identity mismatch")
		}
		if decision.Binding.Policy == ReadWriteAccess {
			policy = publishRetainedPolicy
			grant := retained.RetirementBinding
			if grant.BindingName == role.BindingName && grant.BindingUID == decision.Binding.UID &&
				grant.ClusterRef == identity.ClusterRef && grant.Issuer == identity.Issuer &&
				grant.Namespace == identity.Namespace && grant.ServiceAccount == identity.ServiceAccount {
				policy = retireVersionsPolicy
			}
		}
		// MinIO keys its parent policy mapping by issuer and subject. A
		// binding-scoped subject prevents sessions on different bindings or
		// policy revisions from inheriting each other's privileges.
		digest := sha256.Sum256([]byte(strings.Join([]string{
			identity.Issuer, identity.ClusterRef, identity.Subject, decision.Binding.UID, decision.Bucket.UID, policy,
		}, "\x00")))
		return policy, "codefoundry:storage:" + hex.EncodeToString(digest[:]), nil
	}
	return policy, identity.Subject, nil
}
