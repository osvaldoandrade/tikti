package app

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/gin-gonic/gin"
	"github.com/go-redis/redis/v8"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/osvaldoandrade/tikti/internal/aigateway"
	"github.com/osvaldoandrade/tikti/internal/codeqbinding"
	"github.com/osvaldoandrade/tikti/internal/controllers"
	"github.com/osvaldoandrade/tikti/internal/httpidentity"
	iamaudit "github.com/osvaldoandrade/tikti/internal/iam/audit"
	"github.com/osvaldoandrade/tikti/internal/iam/keyring"
	"github.com/osvaldoandrade/tikti/internal/iam/session"
	"github.com/osvaldoandrade/tikti/internal/nativeauth"
	"github.com/osvaldoandrade/tikti/internal/nativepolicy"
	"github.com/osvaldoandrade/tikti/internal/providers"
	"github.com/osvaldoandrade/tikti/internal/repository"
	"github.com/osvaldoandrade/tikti/internal/scopepolicy"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/internal/storagests"
	"github.com/osvaldoandrade/tikti/internal/utils"
	"github.com/osvaldoandrade/tikti/internal/workloadaccount"
	"github.com/osvaldoandrade/tikti/internal/workloadidentity"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Application wires runtime configuration, the Gin engine and the user service.
type Application struct {
	Config *config.Config
	Engine *gin.Engine
	Redis  *redis.Client

	UserService           services.UserService
	TenantSvc             services.TenantService
	RoleSvc               services.RoleService
	ClientSvc             services.ClientService
	WorkloadSvc           services.WorkloadIdentityService
	WorkloadAccountSvc    services.WorkloadAccountBFFService
	DirectorySvc          services.IdentityDirectoryService
	AuthenticationLimiter repository.AuthenticationAttemptLimiter
	NativeSAMLHandler     http.Handler
}

// NewApplication assembles dependencies (Redis, repository, services) using the provided config.
func NewApplication(cfg *config.Config) (*Application, error) {
	cliRolloutPercent := 100
	var cliEnrollment nativeauth.CLITenantEnrollment
	if cfg != nil && cfg.CodeAdminCLIEnabled {
		var err error
		cliEnrollment, err = nativeauth.NewCLITenantEnrollment(cfg.CodeAdminCLIAllowedTenants)
		if err != nil {
			return nil, err
		}
		if len(cfg.JwtSecret) < 32 || strings.TrimSpace(cfg.ApiKey) == "" {
			return nil, fmt.Errorf("CLI login requires service key and strong session key")
		}
		if cfg.CodeAdminCLIRolloutPercent != nil {
			cliRolloutPercent = *cfg.CodeAdminCLIRolloutPercent
			if cliRolloutPercent < 1 || cliRolloutPercent > 100 {
				return nil, fmt.Errorf("CLI login rollout percent must be between 1 and 100")
			}
		}
	}
	if err := cfg.ValidateNativeSAML(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateCodeAdminCLISessionBinding(); err != nil {
		return nil, err
	}
	var nativeClients *nativepolicy.Registry
	if cfg.NativeSAML.Enabled {
		var err error
		nativeClients, err = nativepolicy.NewRegistry(cfg.NativeSAML.Clients)
		if err != nil {
			return nil, err
		}
	}
	if err := validateWorkloadIdentityRuntimeConfig(cfg); err != nil {
		return nil, err
	}
	// Unconditional: storage STS, forward-auth and every workload exchange share
	// one issuer -> clusterRef map, so a duplicate must never start (ADR-0022 C3).
	if err := cfg.WorkloadIdentity.ValidateTrustedProviderUniqueness(); err != nil {
		return nil, err
	}
	// Enabled-only C3 refusals; startup never calls the authority URL.
	if err := cfg.ValidateCodeQBindings(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateManagedLogs(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateAIGateway(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateTenantRuntimeAuthority(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateIAM(); err != nil {
		return nil, err
	}
	tokenKeyring, err := keyring.ForConfig(cfg)
	if err != nil {
		return nil, err
	}
	mfaGate := &lazyMFAGate{}
	emailObserver := &lazyEmailObserver{}
	if cfg.TenantScopedTokenClaimsV1 || cfg.TenantTargetDiscoveryV2 {
		if err := scopepolicy.ValidateCompiled(); err != nil {
			return nil, fmt.Errorf("validate tenant scope policy: %w", err)
		}
	}
	redisClient, err := providers.NewRedisProvider(cfg)
	if err != nil {
		return nil, fmt.Errorf("init redis provider: %w", err)
	}

	userRepo := repository.NewRedisRepo(redisClient)
	auditSink, auditChain := newAuditSink(cfg, redisClient)
	sessionService, err := newSessionService(cfg, redisClient, auditSink)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	refreshService, err := newRefreshService(cfg, redisClient, sessionService, auditSink)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	credentials, err := newCredentialFeatures(cfg, redisClient, auditSink)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	tenantRepo := repository.NewTenantRepo(redisClient)
	retiredDefault, err := tenantRepo.RetireLegacyDefault(context.Background())
	if err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("retire legacy default tenant: %w", err)
	}
	if retiredDefault {
		log.Printf("identity migration: retired legacy tenant id=%s", domain.RetiredDefaultTenantID)
	}
	membershipRepo := repository.NewMembershipRepo(redisClient)
	roleRepo := repository.NewRoleRepo(redisClient)
	clientRepo := repository.NewClientRepo(redisClient)
	workloadRepo := repository.NewWorkloadBindingRepo(redisClient)
	directoryRepo := repository.NewIdentityDirectoryRepository(redisClient, repository.WithNativeFederationPolicy(nativeClients))
	if _, err := directoryRepo.Backfill(context.Background()); err != nil {
		_ = redisClient.Close()
		return nil, fmt.Errorf("backfill identity directory: %w", err)
	}

	tenantService := services.NewTenantService(tenantRepo)
	roleService := services.NewRoleService(roleRepo)
	clientService := services.NewClientService(clientRepo, services.WithManagedAudienceClients(
		cfg.TenantScopedTokenClaimsV1,
		cfg.TenantScopedTokenClaimsV1Tenants,
	), services.WithDynamicManagedAudienceClients(
		cfg.TenantTargetDiscoveryV2,
		tenantRepo,
	))
	exactTenants, tenantsOK := tenantRepo.(repository.ExactTenantRepository)
	exactRoles, rolesOK := roleRepo.(repository.ExactRoleBatchRepository)
	if !tenantsOK || !rolesOK {
		_ = redisClient.Close()
		return nil, fmt.Errorf("identity directory repositories are unavailable")
	}
	directoryService := services.NewIdentityDirectoryService(
		directoryRepo, userRepo, exactTenants, exactRoles, cfg.IdentityGroupsV1,
		services.WithIdentityDirectoryRateLimits(cfg.HTTP.RateLimits),
		services.WithDirectoryNativeClients(nativeClients),
		credentialDirectoryOption(credentials),
	)

	retainedTenants, retainedOK := tenantRepo.(repository.RetainedTenantRepository)
	if !retainedOK {
		_ = redisClient.Close()
		return nil, fmt.Errorf("tenant runtime authority repository is unavailable")
	}
	var aiAuthority aigateway.Authority
	if cfg.AIGateway.Enabled {
		aiAuthority, err = aigateway.NewClient(cfg.AIGateway.AuthorityURL, time.Duration(cfg.AIGateway.DependencyTimeoutSeconds)*time.Second)
		if err != nil {
			_ = redisClient.Close()
			return nil, err
		}
	}
	userServiceOptions := []services.UserServiceOption{
		services.WithTenantScopedTokenClaimsV1(
			cfg.TenantScopedTokenClaimsV1,
			cfg.TenantScopedTokenClaimsV1Tenants,
			tenantRepo,
		),
		services.WithTenantTargetDiscoveryV2(
			cfg.TenantTargetDiscoveryV2,
			cfg.TenantTargetDiscoveryV2PrincipalTenants,
			tenantRepo,
		),
		services.WithTenantDiscoveryMetrics(
			services.NewTenantDiscoveryMetrics(prometheus.DefaultRegisterer),
		),
		services.WithIdentityDirectoryAccess(directoryRepo),
		services.WithAuthenticationRateLimits(cfg.HTTP.RateLimits),
		services.WithPasswordAttemptLimiter(directoryRepo),
		services.WithCurrentPlatformAdministrators(cfg.SAML.PlatformAdministrators),
		services.WithNativeSAMLClients(nativeClients),
		services.WithCodeAdminCLI(cfg.CodeAdminCLIEnabled, cliRolloutPercent),
		services.WithCLITenantEnrollment(cliEnrollment),
		services.WithCLISessionBinding(cfg.CodeAdminCLISessionBinding),
		services.WithAIGateway(cfg.AIGateway, aiAuthority, retainedTenants),
		// IAM roadmap features (docs/iam); each is a no-op when disabled.
		keyringOption(tokenKeyring),
		mfaGateOption(cfg, mfaGate),
		sessionRegistryOption(cfg, sessionService),
		services.WithEmailChangeObserver(emailObserver),
	}
	userServiceOptions = append(userServiceOptions, refreshOptions(cfg, refreshService)...)
	userServiceOptions = append(userServiceOptions, credentialUserOptions(credentials)...)
	accountNotifications, err := newNotificationPublisher(cfg)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	userServiceOptions = append(userServiceOptions, accountNotificationOptions(cfg, accountNotifications, context.Background())...)
	userService := services.NewUserService(
		userRepo,
		membershipRepo,
		roleService,
		clientService,
		cfg.JwtSecret,
		cfg.IssuerBaseURL,
		cfg.DefaultAudience,
		cfg.JwksPrivateKey,
		cfg.JwksKeyID,
		userServiceOptions...,
	)

	workloadVerifier, err := newWorkloadTokenVerifier(cfg.WorkloadIdentity)
	if err != nil {
		return nil, err
	}
	topicPolicy := cfg.WorkloadIdentity.CodeQTopicController
	workloadOptions := []services.WorkloadIdentityServiceOption{
		services.WithWorkloadAIGateway(cfg.AIGateway, aiAuthority, retainedTenants, userService.(services.AIUserTokenValidator)),
		services.WithCodeQTopicController(services.CodeQTopicControllerIdentity{Enabled: topicPolicy.Enabled, Issuer: topicPolicy.Issuer, ClusterRef: topicPolicy.ClusterRef, Namespace: topicPolicy.Namespace, ServiceAccount: topicPolicy.ServiceAccount, ServiceAccountUID: topicPolicy.ServiceAccountUID}, retainedTenants),
		services.WithTrustedClusterRefs(cfg.WorkloadIdentity.TrustedClusterRefs()),
		services.WithScopedWorkloadBindings(cfg.WorkloadIdentity.ScopedWorkloadBindings),
		services.WithLegacyCodeQAdminGrant(cfg.WorkloadIdentity.LegacyCodeQAdminGrantEnabled()),
		services.WithWorkloadIdentityMetrics(services.NewWorkloadIdentityMetrics(prometheus.DefaultRegisterer)),
	}
	codeqBindingOption, err := newCodeQBindingExchangeOption(cfg, retainedTenants)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	workloadOptions = append(workloadOptions, codeqBindingOption)
	logsOption, err := newManagedLogsOption(cfg, retainedTenants)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	workloadOptions = append(workloadOptions, logsOption)
	communicationsOptions, err := newCommunicationsOptions(cfg, retainedTenants)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	workloadOptions = append(workloadOptions, communicationsOptions...)
	ensureMasterCommunicationsScopes(context.Background(), cfg, clientRepo)
	workloadService := services.NewWorkloadIdentityService(
		workloadRepo,
		workloadVerifier,
		cfg.IssuerBaseURL,
		cfg.JwksPrivateKey,
		cfg.JwksKeyID,
		time.Duration(cfg.WorkloadIdentity.AccessTokenTTLSeconds)*time.Second,
		workloadOptions...,
	)
	storageSTSController, err := newStorageSTSController(cfg, workloadService)
	if err != nil {
		return nil, err
	}
	storageAdminController, err := newObjectStorageAdminController(cfg, userService)
	if err != nil {
		return nil, err
	}
	var storageOIDCController *storagests.OIDCController
	if cfg.StorageSTS.Enabled {
		storageOIDCController = storagests.NewOIDCController(
			cfg.IssuerBaseURL,
			cfg.StorageSTS.OIDCJWKSURL,
			userService,
		)
	}
	var workloadAccountService services.WorkloadAccountBFFService
	if cfg.WorkloadAccountBFF.Enabled {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		err := workloadaccount.Reconcile(ctx, tenantRepo, roleRepo, clientRepo, cfg.WorkloadAccountBFF.Clients)
		cancel()
		if err != nil {
			_ = redisClient.Close()
			return nil, fmt.Errorf("reconcile workload account authority: %w", err)
		}
		workloadAccountService = services.NewWorkloadAccountBFFService(
			workloadService,
			userRepo,
			membershipRepo,
			nil,
			userService,
			repository.NewWorkloadAccountDeletionRepo(redisClient),
			cfg.WorkloadAccountBFF.Clients,
			directoryRepo,
		)
		if refreshService != nil {
			binder, ok := workloadAccountService.(services.WorkloadAccountRefreshBinder)
			if !ok {
				_ = redisClient.Close()
				return nil, fmt.Errorf("workload account broker cannot rotate refresh tokens")
			}
			binder.BindRefreshFamilies(refreshService)
		}
	}

	var nativeHandler http.Handler
	if cfg.NativeSAML.Enabled {
		resolver, err := httpidentity.NewClientIPResolver(cfg.HTTP.TrustedProxyCIDRs)
		if err != nil {
			_ = redisClient.Close()
			return nil, err
		}
		limits := cfg.HTTP.RateLimits.TokenExchange
		if limits.Requests < 1 || limits.WindowSeconds < 1 {
			limits = config.DefaultAuthenticationRateLimits().TokenExchange
		}
		nativeHandler, err = nativeauth.NewHandler(nativeauth.HTTPOptions{
			Issuer: cfg.IssuerBaseURL, CookieName: cfg.SAML.ACS.CookieName, CSRFKey: []byte(cfg.JwtSecret),
			Clients: nativeClients, Store: nativeauth.NewStore(redisClient, nil), Authority: userService.(nativeauth.Authority),
			Audit: nativeauth.RedisAuditor{Client: redisClient}, Limiter: directoryRepo, ResolveIP: resolver.Resolve,
			RateRequests: limits.Requests, RateWindow: time.Duration(limits.WindowSeconds) * time.Second,
		})
		if err != nil {
			_ = redisClient.Close()
			return nil, err
		}
	}
	engine := newSafeEngine()
	if sessionService != nil {
		engine.Use(session.MembershipRevocationHook(sessionService))
	}
	if auditChain != nil {
		engine.Use(iamaudit.Middleware(iamaudit.MiddlewareOptions{
			Sink: auditSink, Actor: controllers.CurrentAdminSubject, ClientIP: ginClientIP(cfg),
		}))
	}
	if cfg.CodeAdminCLIEnabled {
		broker := &nativeauth.CLIBroker{
			Enrollment:   cliEnrollment,
			Store:        nativeauth.NewStore(redisClient, nil),
			Authority:    userService.(nativeauth.CLIAuthority),
			IntegrityKey: []byte(cfg.JwtSecret),
			Audit:        nativeauth.RedisAuditor{Client: redisClient},
		}
		setupCLILogin(engine, installationAPIKey(cfg), broker, directoryRepo)
	}
	setupTenantRuntimeMappings(engine, cfg, retainedTenants)
	setupCodeQTopicAuthority(engine, workloadService)
	setupStorageOIDCMappings(engine, cfg, storageOIDCController)
	setupStorageSTSMappings(engine, cfg, storageSTSController)
	setupObjectStorageBrowserMappings(engine, cfg, storageAdminController)
	setupIdentityDirectoryMappings(engine, cfg, directoryService, userService)
	userByID, userByIDOK := userRepo.(repository.UserIDRepository)
	if !userByIDOK {
		_ = redisClient.Close()
		return nil, fmt.Errorf("user identity repository is unavailable")
	}
	platformUpdateGrants, err := newPlatformUpdateGrantService(cfg, redisClient, userByID, sessionService, auditChain, directoryRepo)
	if err != nil {
		_ = redisClient.Close()
		return nil, err
	}
	setupPlatformUpdateGrantMappings(engine, cfg, platformUpdateGrants, workloadService)
	aiClients, aiClientsOK := clientRepo.(services.AIGatewayClientStore)
	if !aiClientsOK {
		_ = redisClient.Close()
		return nil, fmt.Errorf("AI gateway client authority is unavailable")
	}
	aiAssignments, aiAssignmentsOK := directoryService.(services.AIGatewayAssignmentStore)
	if !aiAssignmentsOK {
		_ = redisClient.Close()
		return nil, fmt.Errorf("AI gateway assignment authority is unavailable")
	}
	setupAIGatewayIdentityMappings(engine, cfg, services.NewAIGatewayIdentityService(tenantRepo, roleService, aiClients, aiAssignments), userService)
	if err := setupIAMFeatures(engine, cfg, iamDependencies{
		redis: redisClient, clients: clientService, users: userService, limiter: directoryRepo,
		userByID: userRepo.(repository.UserIDRepository), mfaGate: mfaGate, userRepo: userRepo,
		directory: directoryService, background: context.Background(),
		audit: auditSink, auditChain: auditChain, sessions: sessionService, refresh: refreshService,
		credentialGuard: credentialGuardOf(credentials), emailObserver: emailObserver, tenants: tenantRepo,
	}); err != nil {
		_ = redisClient.Close()
		return nil, err
	}

	return &Application{
		Config:                cfg,
		Engine:                engine,
		Redis:                 redisClient,
		UserService:           userService,
		TenantSvc:             tenantService,
		RoleSvc:               roleService,
		ClientSvc:             clientService,
		WorkloadSvc:           workloadService,
		WorkloadAccountSvc:    workloadAccountService,
		DirectorySvc:          directoryService,
		AuthenticationLimiter: directoryRepo,
		NativeSAMLHandler:     nativeHandler,
	}, nil
}

// newCodeQBindingExchangeOption wires the default-off ADR-0022 C3 grant. When
// disabled no authority client exists and every codeqTopicId request is
// refused with FeatureDisabled.
func newCodeQBindingExchangeOption(cfg *config.Config, tenants services.CodeQTopicTenantReader) (services.WorkloadIdentityServiceOption, error) {
	bindings := cfg.WorkloadIdentity.CodeQBindings
	if !bindings.Enabled {
		return services.WithCodeQBindingExchange(services.CodeQBindingExchangeConfig{}, nil, nil), nil
	}
	timeout := time.Duration(bindings.DependencyTimeoutSeconds) * time.Second
	authority, err := codeqbinding.NewClient(bindings.AuthorityURL, &http.Client{}, timeout)
	if err != nil {
		return nil, fmt.Errorf("initialize CodeQ binding authority client: %w", err)
	}
	return services.WithCodeQBindingExchange(services.CodeQBindingExchangeConfig{
		Enabled:              true,
		AccessTokenTTL:       time.Duration(bindings.AccessTokenTTLSeconds) * time.Second,
		MaximumConcurrent:    bindings.MaximumConcurrent,
		PerIdentityPerMinute: bindings.PerIdentityPerMinute,
	}, authority, tenants), nil
}

type storageProjectedTokenVerifier struct {
	service services.WorkloadIdentityService
}

func (v storageProjectedTokenVerifier) Verify(ctx context.Context, token string) (domain.WorkloadSubject, error) {
	if v.service == nil {
		return domain.WorkloadSubject{}, domain.ErrWorkloadIdentityUnavailable
	}
	return v.service.VerifyProjectedToken(ctx, token)
}

func newStorageSTSController(cfg *config.Config, workloadService services.WorkloadIdentityService) (*storagests.Controller, error) {
	if cfg == nil || !cfg.StorageSTS.Enabled {
		return nil, nil
	}
	if workloadService == nil || cfg.WorkloadIdentity.Audience != "tikti-workload-exchange" ||
		(cfg.WorkloadIdentity.Issuer != "" && cfg.WorkloadIdentity.ClusterRef == "") {
		return nil, fmt.Errorf("storage STS requires exact workload identity verification")
	}
	for _, provider := range cfg.WorkloadIdentity.Providers {
		if strings.TrimSpace(provider.ClusterRef) == "" {
			return nil, fmt.Errorf("storage STS requires a clusterRef for every workload issuer")
		}
	}
	signer, err := storagests.NewSigner(storagests.SigningConfig{
		Issuer: cfg.IssuerBaseURL, ServiceSubject: cfg.StorageSTS.ServiceSubject,
		KeyID: cfg.JwksKeyID, PrivateKeyPEM: cfg.JwksPrivateKey,
		ServiceAssertionTTL: time.Duration(cfg.StorageSTS.ServiceAssertionTTLSeconds) * time.Second,
		CredentialTTL:       time.Duration(cfg.StorageSTS.CredentialTTLSeconds) * time.Second,
		ReadOnlyPolicy:      cfg.StorageSTS.ReadOnlyPolicy, ReadWritePolicy: cfg.StorageSTS.ReadWritePolicy,
		RetainedBuckets: cfg.StorageSTS.RetainedBuckets,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize storage STS signer: %w", err)
	}
	timeout := time.Duration(cfg.StorageSTS.DependencyTimeoutSeconds) * time.Second
	authorizer, err := storagests.NewAuthorizerClient(cfg.StorageSTS.AuthorizerURL, &http.Client{Timeout: timeout}, timeout)
	if err != nil {
		return nil, fmt.Errorf("initialize storage authorizer client")
	}
	minio, err := storagests.NewMinIOClient(cfg.StorageSTS.MinIOSTSEndpoint, &http.Client{Timeout: timeout}, timeout)
	if err != nil {
		return nil, fmt.Errorf("initialize MinIO STS client")
	}
	metrics := storagests.NewMetrics(prometheus.DefaultRegisterer)
	broker, err := storagests.NewService(
		storageProjectedTokenVerifier{service: workloadService}, signer, authorizer, minio,
		cfg.StorageSTS.MaximumConcurrent, metrics,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize storage STS broker: %w", err)
	}
	return storagests.NewController(cfg.StorageSTS.SyntheticAccountID, broker, metrics), nil
}

func newObjectStorageAdminController(cfg *config.Config, userService services.UserService) (*storagests.AdminController, error) {
	if cfg == nil || !cfg.ObjectStorageBrowser.Enabled {
		return nil, nil
	}
	if !cfg.StorageSTS.Enabled || userService == nil {
		return nil, fmt.Errorf("object storage browser requires storage STS and access-token validation")
	}
	signer, err := storagests.NewSigner(storagests.SigningConfig{
		Issuer: cfg.IssuerBaseURL, ServiceSubject: cfg.StorageSTS.ServiceSubject,
		KeyID: cfg.JwksKeyID, PrivateKeyPEM: cfg.JwksPrivateKey,
		ServiceAssertionTTL: time.Duration(cfg.StorageSTS.ServiceAssertionTTLSeconds) * time.Second,
		CredentialTTL:       time.Duration(cfg.StorageSTS.CredentialTTLSeconds) * time.Second,
		ReadOnlyPolicy:      cfg.StorageSTS.ReadOnlyPolicy, ReadWritePolicy: cfg.StorageSTS.ReadWritePolicy,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize administrative storage signer: %w", err)
	}
	timeout := time.Duration(cfg.StorageSTS.DependencyTimeoutSeconds) * time.Second
	authorizer, err := storagests.NewAdminAuthorizerClient(
		cfg.ObjectStorageBrowser.AdminAuthorizerURL,
		&http.Client{Timeout: timeout},
		timeout,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize administrative storage authorizer")
	}
	minio, err := storagests.NewMinIOClient(
		cfg.StorageSTS.MinIOSTSEndpoint,
		&http.Client{Timeout: timeout},
		timeout,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize administrative MinIO client")
	}
	deleteCohortTenants := []string(nil)
	if cfg.ObjectStorageBrowser.DeleteEnabled {
		deleteCohortTenants = cfg.ObjectStorageBrowser.DeleteCohortTenants
	}
	var tokens storagests.AdminAccessTokenValidator = userService
	if cfg.CodeAdminCLISessionBinding {
		tokens = nativeCLIRefusingValidator{inner: userService}
	}
	broker, err := storagests.NewAdminServiceWithDelete(
		tokens, signer, authorizer, minio, minio,
		cfg.IssuerBaseURL, cfg.DefaultAudience, cfg.ObjectStorageBrowser.CohortTenants,
		deleteCohortTenants,
		cfg.StorageSTS.MaximumConcurrent,
	)
	if err != nil {
		return nil, fmt.Errorf("initialize administrative object storage broker: %w", err)
	}
	return storagests.NewAdminControllerWithMetrics(broker, storagests.NewMetrics(prometheus.DefaultRegisterer)), nil
}

func newWorkloadTokenVerifier(cfg config.WorkloadIdentityConfig) (services.WorkloadTokenVerifier, error) {
	type provider struct {
		clusterRef, issuer, jwksURL, bearerTokenFile, authentication string
	}
	if err := cfg.ValidateTrustedProviderUniqueness(); err != nil {
		return nil, err
	}
	providers := make([]provider, 0, len(cfg.Providers)+1)
	if strings.TrimSpace(cfg.Issuer) != "" {
		providers = append(providers, provider{cfg.ClusterRef, cfg.Issuer, cfg.JWKSURL, cfg.JWKSBearerTokenFile, "none"})
	}
	for _, item := range cfg.Providers {
		providers = append(providers, provider{item.ClusterRef, item.Issuer, item.JWKSURL, item.JWKSBearerTokenFile, item.Authentication})
	}
	if len(providers) == 0 {
		return nil, nil
	}
	trusted := make(map[string]workloadidentity.TokenVerifier, len(providers))
	for _, item := range providers {
		httpClient := &http.Client{Timeout: time.Duration(cfg.HTTPTimeoutSeconds) * time.Second}
		if item.authentication == "gcp" {
			tokenSource, tokenErr := google.DefaultTokenSource(context.Background(), "https://www.googleapis.com/auth/cloud-platform")
			if tokenErr != nil {
				return nil, fmt.Errorf("init GCP workload identity JWKS authentication: %w", tokenErr)
			}
			httpClient = oauth2.NewClient(context.Background(), tokenSource)
			httpClient.Timeout = time.Duration(cfg.HTTPTimeoutSeconds) * time.Second
		} else if tokenFile := strings.TrimSpace(item.bearerTokenFile); tokenFile != "" {
			transport, transportErr := workloadidentity.NewBearerTokenFileTransport(tokenFile, http.DefaultTransport)
			if transportErr != nil {
				return nil, fmt.Errorf("init workload identity JWKS authentication: %w", transportErr)
			}
			httpClient.Transport = transport
		}
		verifier, verifierErr := workloadidentity.NewJWKSVerifier(
			item.issuer, cfg.Audience, item.jwksURL, httpClient,
			time.Duration(cfg.JWKSCacheTTLSeconds)*time.Second,
		)
		if verifierErr != nil {
			return nil, fmt.Errorf("init workload identity verifier for issuer %q: %w", item.issuer, verifierErr)
		}
		verifier.WithClusterRef(item.clusterRef)
		issuer := strings.TrimSpace(item.issuer)
		if _, duplicate := trusted[issuer]; duplicate {
			// Never let a later provider silently replace an earlier issuer.
			return nil, fmt.Errorf("workload identity provider issuer %q is duplicated", issuer)
		}
		trusted[issuer] = verifier
	}
	if len(trusted) == 1 {
		for _, verifier := range trusted {
			return verifier, nil
		}
	}
	verifier, err := workloadidentity.NewMultiIssuerVerifier(trusted)
	if err != nil {
		return nil, fmt.Errorf("init multi-cluster workload identity verifier: %w", err)
	}
	return verifier, nil
}

func validateWorkloadIdentityRuntimeConfig(cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("configuration is required")
	}
	if strings.TrimSpace(cfg.WorkloadIdentity.Issuer) == "" && len(cfg.WorkloadIdentity.Providers) == 0 {
		return nil
	}
	if isUnresolvedPlaceholder(cfg.ApiKey) {
		return fmt.Errorf("workload identity binding administration requires an API key")
	}
	if isUnresolvedPlaceholder(cfg.IssuerBaseURL) || isUnresolvedPlaceholder(cfg.JwksKeyID) {
		return fmt.Errorf("workload identity token issuer and signing key id are required")
	}
	key, err := utils.ParseRSAPrivateKey(cfg.JwksPrivateKey)
	if err != nil {
		return fmt.Errorf("workload identity signing key is invalid: %w", err)
	}
	if key.N.BitLen() < 2048 {
		return fmt.Errorf("workload identity signing key must be at least 2048 bits")
	}
	return nil
}

// keyringOption avoids storing a typed-nil keyring in the service interface.
func keyringOption(ring *keyring.Keyring) services.UserServiceOption {
	if ring == nil {
		return services.WithKeyring(nil)
	}
	return services.WithKeyring(ring)
}

func isUnresolvedPlaceholder(value string) bool {
	value = strings.TrimSpace(value)
	return value == "" || (strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}"))
}

// Run starts the HTTP server on the configured port and logs fatal errors.
func (app *Application) Run() {
	addr := fmt.Sprintf(":%d", app.Config.Port)
	log.Printf("Tikti running at %s\n", addr)
	if err := app.Engine.Run(addr); err != nil {
		log.Fatalf("server run error: %v", err)
	}
}
