package app

import (
	"context"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Background delivery of the notifications the user service sends itself.
// Security warnings and e-mail sign-in links use separate queues, so a flood
// of sign-in requests cannot crowd out a "was this you?" warning, and each
// tenant may hold only a share of the sign-in queue.
const (
	accountNotificationWorkers = 4
	accountNotificationQueue   = 256
	accountNotificationTimeout = 15 * time.Second
	emailSignInTenantShare     = 16
)

// accountNotificationOptions wires what the user service publishes through
// the identity notifier: "was this you?" warnings of self-service password
// and e-mail changes and, with iam.emailSignIn.deliver, e-mail sign-in
// links. Without a publisher it adds nothing.
func accountNotificationOptions(cfg *config.Config, publisher notify.Publisher, background context.Context) []services.UserServiceOption {
	if cfg == nil || publisher == nil {
		return nil
	}
	if background == nil {
		background = context.Background()
	}
	warnings := notify.NewDispatcher(background, publisher, accountNotificationWorkers, accountNotificationQueue, accountNotificationTimeout)
	options := []services.UserServiceOption{services.WithAccountChangeNotifier(accountChangeNotifier{dispatch: warnings})}
	if cfg.IAM.EmailSignIn.Deliver {
		signIn := notify.NewDispatcher(background, publisher, accountNotificationWorkers, accountNotificationQueue, accountNotificationTimeout)
		options = append(options, services.WithEmailSignInDelivery(&emailSignInDelivery{
			dispatch: signIn, publisher: publisher, link: cfg.IAM.EmailSignIn.SignInURL,
			share: emailSignInTenantShare, pending: map[string]int{},
		}))
	}
	return options
}

// accountChangeNotifier implements services.AccountChangeNotifier.
type accountChangeNotifier struct{ dispatch *notify.Dispatcher }

func (n accountChangeNotifier) NotifyPasswordChanged(_ context.Context, user *domain.User) {
	if user != nil {
		n.dispatch.Submit(accountEvent(notify.TypePasswordChanged, user, user.Email))
	}
}

func (n accountChangeNotifier) NotifyEmailChanged(_ context.Context, user *domain.User, previousEmail string) {
	if user != nil && strings.TrimSpace(previousEmail) != "" {
		n.dispatch.Submit(accountEvent(notify.TypeEmailChanged, user, previousEmail))
	}
}

// emailSignInDelivery implements services.EmailSignInDelivery: requests run
// on their own background dispatcher, each tenant holding at most share of
// its queue, and the code travels only in the fragment of the sign-in link,
// to the account's own address.
type emailSignInDelivery struct {
	dispatch  *notify.Dispatcher
	publisher notify.Publisher
	link      string
	share     int

	mu      sync.Mutex
	pending map[string]int
}

func (d *emailSignInDelivery) Go(tenantID string, job func(context.Context)) bool {
	d.mu.Lock()
	if d.pending[tenantID] >= d.share {
		d.mu.Unlock()
		return false
	}
	d.pending[tenantID]++
	d.mu.Unlock()
	release := func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.pending[tenantID]--; d.pending[tenantID] <= 0 {
			delete(d.pending, tenantID)
		}
	}
	if !d.dispatch.Go(func(ctx context.Context) {
		defer release()
		job(ctx)
	}) {
		release()
		return false
	}
	return true
}

func (d *emailSignInDelivery) DeliverEmailSignIn(ctx context.Context, tenantID string, user *domain.User, code string, expiresAt time.Time) error {
	if user == nil || code == "" {
		return notify.ErrUnavailable
	}
	event := accountEvent(notify.TypeEmailSignInRequested, user, user.Email)
	event.TenantID = tenantID
	event.ActionURL = d.link + "#" + url.Values{"oobCode": {code}, "email": {user.Email}}.Encode()
	event.ExpiresAt = expiresAt.UTC()
	return d.publisher.Publish(ctx, event)
}

func accountEvent(eventType string, user *domain.User, email string) notify.Event {
	event := notify.Event{EventID: uuid.NewString(), Type: eventType, OccurredAt: time.Now().UTC(), UserID: user.Id, Email: email}
	if user.CompanyId != nil {
		event.TenantID = strings.TrimSpace(*user.CompanyId)
	}
	return event
}
