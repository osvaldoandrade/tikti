package storagests

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/osvaldoandrade/tikti/pkg/domain"
)

func TestSignerSeparatesServiceAndMinIOAssertions(t *testing.T) {
	key, privatePEM := storageTestKey(t)
	signer, err := NewSigner(SigningConfig{
		Issuer: "https://tikti.example.com", ServiceSubject: "tikti:object-storage-sts", KeyID: "tikti-key-1",
		PrivateKeyPEM: privatePEM, ServiceAssertionTTL: time.Minute, CredentialTTL: 15 * time.Minute,
		ReadOnlyPolicy: "code-admin-object-readonly-v1", ReadWritePolicy: "code-admin-object-readwrite-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	serviceToken, err := signer.SignServiceAssertion(now)
	if err != nil {
		t.Fatal(err)
	}
	serviceClaims := parseStorageTestToken(t, key, serviceToken)
	if serviceClaims["iss"] != "https://tikti.example.com" || serviceClaims["aud"] != AuthorizerAudience ||
		serviceClaims["sub"] != "tikti:object-storage-sts" || serviceClaims["jti"] == "" ||
		int64(serviceClaims["exp"].(float64)-serviceClaims["iat"].(float64)) != 60 {
		t.Fatalf("service claims = %#v", serviceClaims)
	}
	for _, forbidden := range []string{"tid", "tenantId", "scope", "policy", "preferred_username", "bucket_uid"} {
		if _, found := serviceClaims[forbidden]; found {
			t.Fatalf("service assertion contains %q: %#v", forbidden, serviceClaims)
		}
	}

	approval := Approval{
		Identity: domain.WorkloadSubject{
			Subject: "system:serviceaccount:workload-payments:payments-api", Issuer: "https://cluster.example.com",
			ClusterRef: "code-cloud", Namespace: "workload-payments", ServiceAccount: "payments-api",
		},
		Role:     Role{TenantID: "payments", Namespace: "workload-payments", BindingName: "payments-api-invoices"},
		Decision: allowDecision(ReadWriteAccess),
	}
	minioToken, err := signer.SignMinIOAssertion(now, approval)
	if err != nil {
		t.Fatal(err)
	}
	minioClaims := parseStorageTestToken(t, key, minioToken)
	if minioClaims["aud"] != MinIOAudience || minioClaims["client_id"] != MinIOAudience ||
		minioClaims["sub"] != approval.Identity.Subject || minioClaims["tid"] != "payments" ||
		minioClaims["cluster_ref"] != "code-cloud" || minioClaims["namespace"] != "workload-payments" ||
		minioClaims["service_account"] != "payments-api" || minioClaims["binding_uid"] != "binding-uid" ||
		minioClaims["bucket_uid"] != "bucket-uid" || minioClaims["preferred_username"] != "cf-payments-invoices-47e89ff7e282" ||
		minioClaims["policy"] != "code-admin-object-readwrite-v1" ||
		int64(minioClaims["exp"].(float64)-minioClaims["iat"].(float64)) != 900 {
		t.Fatalf("MinIO claims = %#v", minioClaims)
	}
	if _, found := minioClaims["roleArn"]; found {
		t.Fatalf("MinIO assertion contains request role: %#v", minioClaims)
	}
}

func TestSignerCreatesOperationBoundAdministrativeMinIOAssertion(t *testing.T) {
	key, privatePEM := storageTestKey(t)
	signer, err := NewSigner(SigningConfig{
		Issuer: "https://tikti.example.com", ServiceSubject: "tikti:object-storage-sts", KeyID: "tikti-key-1",
		PrivateKeyPEM: privatePEM, ServiceAssertionTTL: time.Minute, CredentialTTL: 15 * time.Minute,
		ReadOnlyPolicy: "code-admin-object-readonly-v1", ReadWritePolicy: "code-admin-object-readwrite-v1",
	})
	if err != nil {
		t.Fatal(err)
	}
	approval := AdminApproval{
		ActorSubject: "user-1", TenantID: "payments", Operation: AdminOperationUpload,
		Decision: adminAllowDecision(ReadWriteAccess),
	}
	tokenValue, err := signer.SignAdminMinIOAssertion(time.Unix(1_800_000_000, 0).UTC(), approval)
	if err != nil {
		t.Fatal(err)
	}
	claims := parseStorageTestToken(t, key, tokenValue)
	if claims["aud"] != MinIOAudience || claims["sub"] != "user-1" || claims["tid"] != "payments" ||
		claims["administrative_operation"] != string(AdminOperationUpload) ||
		claims["bucket_uid"] != "bucket-uid" || claims["preferred_username"] != "cf-payments-invoices-47e89ff7e282" ||
		claims["policy"] != "code-admin-object-readwrite-v1" ||
		int64(claims["exp"].(float64)-claims["iat"].(float64)) != 900 {
		t.Fatalf("administrative MinIO claims = %#v", claims)
	}
	for _, forbidden := range []string{"scope", "accessToken", "accessTokenSha256", "objectKey", "url"} {
		if _, found := claims[forbidden]; found {
			t.Fatalf("administrative assertion contains %q: %#v", forbidden, claims)
		}
	}
}

func TestSignerScopesRetainedBucketPoliciesToBindings(t *testing.T) {
	const (
		bucketUID  = "10101010-1010-4010-8010-101010101010"
		bindingUID = "20202020-2020-4020-8020-202020202020"
	)
	decision := allowDecision(ReadWriteAccess)
	decision.Bucket.UID, decision.Binding.UID = bucketUID, bindingUID
	approval := Approval{
		Identity: domain.WorkloadSubject{
			Subject: "system:serviceaccount:workload-payments:payments-api", ServiceAccount: "payments-api",
			Namespace: "workload-payments", Issuer: "https://container.example.com/cluster/primary", ClusterRef: "primary",
		},
		Role:     Role{TenantID: "payments", Namespace: "workload-payments", BindingName: "invoices-retirement"},
		Decision: decision,
	}
	bucket := domain.StorageRetainedBucket{
		TenantID: approval.Role.TenantID, BucketUID: bucketUID, ProviderBucketName: decision.Bucket.ProviderBucketName,
		RetirementBinding: domain.StorageRetirementBinding{
			BindingName: approval.Role.BindingName, BindingUID: bindingUID, ClusterRef: approval.Identity.ClusterRef,
			Issuer: approval.Identity.Issuer, Namespace: approval.Identity.Namespace, ServiceAccount: approval.Identity.ServiceAccount,
		},
	}
	key, privatePEM := storageTestKey(t)
	cfg := SigningConfig{
		Issuer: "https://tikti.example.com", ServiceSubject: "tikti:object-storage-sts", KeyID: "tikti-key-1",
		PrivateKeyPEM: privatePEM, ServiceAssertionTTL: time.Minute, CredentialTTL: 15 * time.Minute,
		ReadOnlyPolicy: "code-admin-object-readonly-v1", ReadWritePolicy: "code-admin-object-readwrite-v1",
		RetainedBuckets: []domain.StorageRetainedBucket{bucket},
	}
	signer, err := NewSigner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0).UTC()
	subjects := make(map[string]string)
	for _, tc := range []struct {
		name, policy string
		mutate       func(*Approval)
	}{
		{name: "retirement binding", policy: retireVersionsPolicy},
		{name: "same service with another binding", policy: publishRetainedPolicy, mutate: func(a *Approval) {
			a.Role.BindingName = "invoices-publisher"
			a.Decision.Binding.UID = "30303030-3030-4030-8030-303030303030"
		}},
		{name: "different cluster issuer", policy: publishRetainedPolicy, mutate: func(a *Approval) {
			a.Identity.Issuer = "https://container.example.com/cluster/other"
		}},
		{name: "different cluster", policy: publishRetainedPolicy, mutate: func(a *Approval) {
			a.Identity.ClusterRef = "other-cluster"
		}},
		{name: "different service account", policy: publishRetainedPolicy, mutate: func(a *Approval) {
			a.Identity.Subject = "system:serviceaccount:workload-payments:other"
			a.Identity.ServiceAccount = "other"
		}},
		{name: "read-only binding stays read-only", policy: cfg.ReadOnlyPolicy, mutate: func(a *Approval) {
			a.Decision.Binding.Policy = ReadOnlyAccess
		}},
		{name: "recreated bucket", mutate: func(a *Approval) {
			a.Decision.Bucket.UID = "40404040-4040-4040-8040-404040404040"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := approval
			b, object := *current.Decision.Binding, *current.Decision.Bucket
			current.Decision.Binding, current.Decision.Bucket = &b, &object
			if tc.mutate != nil {
				tc.mutate(&current)
			}
			token, err := signer.SignMinIOAssertion(now, current)
			if tc.policy == "" {
				if err == nil || token != "" {
					t.Fatal("retained bucket scope mismatch issued credentials")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			claims := parseStorageTestToken(t, key, token)
			subject, ok := claims["sub"].(string)
			if !ok || subject == "" || subject == current.Identity.Subject ||
				claims["workload_subject"] != current.Identity.Subject || claims["policy"] != tc.policy {
				t.Fatal("assertion lacks the exact retained-bucket policy and binding-scoped identity")
			}
			if former, duplicate := subjects[subject]; duplicate {
				t.Fatalf("permission states %q and %q share a provider parent identity", former, tc.name)
			}
			subjects[subject] = tc.name
		})
	}

	cfg.RetainedBuckets[0].RetirementBinding = domain.StorageRetirementBinding{}
	withdrawn, err := NewSigner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	token, err := withdrawn.SignMinIOAssertion(now, approval)
	if err != nil {
		t.Fatal(err)
	}
	if claims := parseStorageTestToken(t, key, token); claims["policy"] != publishRetainedPolicy {
		t.Fatal("withdrawing the retirement grant must leave the scope protected")
	}
}

func storageTestKey(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return key, string(encoded)
}

func parseStorageTestToken(t *testing.T, key *rsa.PrivateKey, tokenValue string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	parsed, err := jwt.NewParser(jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}), jwt.WithoutClaimsValidation()).ParseWithClaims(
		tokenValue, claims, func(*jwt.Token) (interface{}, error) { return &key.PublicKey, nil },
	)
	if err != nil || parsed == nil || !parsed.Valid {
		t.Fatalf("parse assertion: %v", err)
	}
	return claims
}

func allowDecision(policy string) AuthorizationDecision {
	return AuthorizationDecision{
		SchemaVersion: ObjectStorageVersion, Allowed: true, Reason: "Allowed",
		Binding: &AuthorizationBinding{UID: "binding-uid", Generation: 4, Policy: policy},
		Bucket: &AuthorizationBucket{
			UID: "bucket-uid", Generation: 3, ObservedGeneration: 3,
			ProviderBucketName: "cf-payments-invoices-47e89ff7e282", Endpoint: "https://s3.example.com",
			STSEndpoint: "https://sts.example.com", Region: "us-central1",
		},
		Installation:                &AuthorizationInstallation{ID: "storage-code", Region: "us-central1"},
		MaximumCredentialTTLSeconds: 900,
	}
}
