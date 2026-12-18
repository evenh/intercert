package server

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	api "github.com/evenh/intercert/pkg/api/v1alpha1"
	"github.com/evenh/intercert/pkg/store"
)

// GetSettings returns the settings that an administrator can change.
func (s *AdminService) GetSettings(ctx context.Context, _ *api.GetSettingsRequest) (*api.GetSettingsResponse, error) {
	if _, err := require(ctx, roleViewer); err != nil {
		return nil, err
	}
	settings, err := store.LoadSettings(ctx, s.db)
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	return &api.GetSettingsResponse{Settings: toAPISettings(settings)}, nil
}

// UpdateSettings changes the settings. All replicas and machines use the new values at their
// next read: a machine within 10 minutes.
func (s *AdminService) UpdateSettings(ctx context.Context, req *api.UpdateSettingsRequest) (*api.UpdateSettingsResponse, error) {
	p, err := require(ctx, roleAdmin)
	if err != nil {
		return nil, err
	}
	interval := time.Duration(req.GetSettings().GetReconcileIntervalSeconds()) * time.Second
	if interval < store.MinReconcileInterval || interval > store.MaxReconcileInterval {
		return nil, status.Errorf(codes.InvalidArgument, "the reconcile interval must be from %s to %s",
			store.MinReconcileInterval, store.MaxReconcileInterval)
	}
	settings := store.Settings{ReconcileInterval: interval}
	err = store.InTx(ctx, s.db, func(tx *sql.Tx) error {
		if saveErr := store.SaveSettings(ctx, tx, settings); saveErr != nil {
			return saveErr
		}
		return store.RecordAdminAction(ctx, tx, store.AdminAction{
			Actor: p.actor(), Action: "update_settings", Detail: fmt.Sprintf("reconcile interval %s", interval),
		})
	})
	if err != nil {
		return nil, s.unavailable(ctx, err)
	}
	return &api.UpdateSettingsResponse{Settings: toAPISettings(settings)}, nil
}

func toAPISettings(s store.Settings) *api.Settings {
	return &api.Settings{ReconcileIntervalSeconds: int64(s.ReconcileInterval / time.Second)}
}
