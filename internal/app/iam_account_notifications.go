package app

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/osvaldoandrade/tikti/internal/iam/notify"
	"github.com/osvaldoandrade/tikti/internal/services"
	"github.com/osvaldoandrade/tikti/pkg/config"
	"github.com/osvaldoandrade/tikti/pkg/domain"
)

// Background delivery of the notifications the user service sends itself.
const (
	accountNotificationWorkers = 4
	accountNotificationQueue   = 256
	accountNotificationTimeout = 15 * time.Second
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
	dispatcher := notify.NewDispatcher(background, publisher, accountNotificationWorkers, accountNotificationQueue, accountNotificationTimeout)
	options := []services.UserServiceOption{services.WithAccountChangeNotifier(accountChangeNotifier{dispatch: dispatcher})}
	if cfg.IAM.EmailSignIn.Deliver {
		options = append(options, services.WithEmailSignInDelivery(emailSignInDelivery{dispatch: dispatcher, publisher: publisher, link: cfg.IAM.EmailSignIn.SignInURL}))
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
// on the background dispatcher, and the code travels only in the fragment of
// the sign-in link, to the account's own address.
type emailSignInDelivery struct {
	dispatch  *notify.Dispatcher
	publisher notify.Publisher
	link      string
}

func (d emailSignInDelivery) Go(job func(context.Context)) bool { return d.dispatch.Go(job) }

func (d emailSignInDelivery) DeliverEmailSignIn(ctx context.Context, tenantID string, user *domain.User, code string, expiresAt time.Time) error {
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
